//! Encrypted folders in the Mac app (FIL-05, E23-S4) over larsal-folders.
//!
//! What crosses: Swift sends paths it chose, names as typed, opaque item and view
//! numbers, and a folder password only as the user typed it, a keystroke at a time into
//! [`FolderTyped`], or the id of the vault entry that keeps it. It gets back rows (a
//! cleaned name, a kind, a size, a storage date), progress (a step and byte counts), one
//! fixed message, and for the one file the user opened, bounded pages of its content:
//! the user-requested presentation of FIL-05.7. No folder key, file key or password
//! goes back.
//!
//! Where the secrets live: the typed password in [`FolderTyped`] (wiped when set again,
//! cleared or dropped) and, for a password the vault keeps, a copy taken from the entry in
//! a wiping string for one key derivation. The keys live in the folder's
//! `larsal_folders::Vault`, wiped at lock. An opened file is a proven, nameless ciphertext
//! copy in the app's folder stores, held by one handle (`larsal_folders::Opened`);
//! plaintext exists only in the page buffer of one call, which the zeroing allocator wipes
//! when it goes, and in Swift's page while the view shows it. No readable copy is ever
//! written to disk (FIL-06.15). A lock of the vault that gave the password, Lock All and
//! quit revoke the folder before they return: every view closes and every item number is
//! refused at once; the keys are wiped on the thread "larsal-folder-lock", and the numbers'
//! memory is freed there after the keys; Lock Folder wipes them, then frees the numbers,
//! before it returns. A lock revokes on the calling thread: the work is revoked at once,
//! every view closes there, under the views lock, and every item number is refused at once;
//! the numbers' memory is freed on larsal-folder-lock after the keys. So a revoke waits for
//! one whole view call already in hand: its page read under the views lock (`read_range`,
//! at most 1 MiB), then `view_range`'s copy and wipe, `view_text`'s UTF-8 check and copy,
//! or `view_bytes`' rows (measured 2026-12-05 14:19:46 to 14:19:47 +03, load 12.11 8.55
//! 7.29, on the charger at 100% and charged, powermode 0, fastest, median and slowest of 21
//! calls: a whole `view_range` of 1 MiB 0.75, 0.79 and 0.85 ms; `view_text` of 64 KiB 0.08,
//! 0.08 and 0.11 ms; `view_bytes` of 256 rows 0.17, 0.17 and 0.23 ms). The key wipe waits
//! only for the page read (`read_range` of 1 MiB alone 0.47, 0.49 and 0.58 ms) and for the
//! work in hand to reach its next check. In the same run, Lock All returned in 0.04, 0.03
//! and 0.03 ms with 10,003, 100,003 and 1,000,003 item numbers, and `folders_wait_wiped`
//! was true 0.13, 0.81 and 5.45 ms later, the numbers freed after the wipe. From the revoke
//! to its return, a stopped call does only the store call in hand and then its stop's
//! cleanup. Every store call of the folder crate (a create, write, sync, rename, swap,
//! remove, folder make or remove, read of bytes or of names, journal save, record discard)
//! goes through one module, and each forward call asks for the lock before it, so a stop
//! never starts the next one; a journal save (a create, a write, two syncs and a rename)
//! and a record's discard (four removals and one sync) are each one store call, asked once.
//! A release asks before it gives each chunk to its sink, and a pipeline worker reads the
//! revoke before each chunk's work and leaves the chunks still queued undone. Each change
//! commits at its Done record: what it must remove for good (a version that came out of an
//! update, a Keep Both duplicate, a move's emptied old home, a deleted folder's content
//! folder) first goes into its staging folder by a rename, and goes only after that record.
//! So a stop can put back every change the call made, and the cleanup has calls of its own,
//! which ask nothing and read only the proof of the node each acts on (its identity in
//! place, right before the step, and a folder's whole listing): closing the handles the
//! call holds; putting back, last first, each node it set aside, published, moved or
//! swapped, at most `MAX_PUT_BACKS` (6, the matrix's longest list, U9) put backs, each by
//! the exact inverse of the step that made it (one rename; an update by one
//! swap, or three renames on a volume without the swap call; a publish under a shortened
//! name by the renames that undo it), with a sync of each folder it touched (a move within
//! one folder syncs that folder twice); removing what the call made, or took into its
//! staging folder, and proved its own (a record's copies, journal, journal scratch and
//! folder when its copy is not whole; a home a move made, by its exact names; what its
//! staging folder holds of its own, then that folder; a capture's scratch copy; a new
//! folder's content folder, by its exact names, with one folder sync); at most one journal
//! record, the Aborted seal (one create of the journal scratch file, one write, two syncs
//! and one rename), made before the first put back; the free of what it holds, after its
//! turn; and an OS call already issued. A stopped call answers Locked with the folder as it
//! was before it (a tree delete: as before its item in hand, the items before it done). A
//! stop seals its record Aborted, then puts back its changes, last first, each by the exact
//! inverse of its step and only to the place the node left. If a put back cannot prove its
//! node, finds that place taken, or finds a folder it must remove not empty, nothing more
//! moves: every node stays where it is, the staging folder and the record's base and new
//! copies are kept, and the call answers Uncertain; the user's versions are in the recovery
//! copies. A crash during the put backs leaves the Aborted record; the next unlock moves
//! and removes nothing of it, except a folder node the record proves by its ID, which goes
//! back to its own place when that is free and its content folder is there; it answers
//! Uncertain, and the record stays listed with its base and new copies, and such a record
//! whose staging folder is still there is not discarded (Uncertain). A record a crash left
//! before its Done is finished forward only where a unique byte proves every node it acts
//! on: a folder's dir.c9r holding the record's ID, or a version's or a backup's bytes the
//! record's. A name (a plain name, a name.c9s) proves nothing, so a node with no such byte
//! (an empty folder, a shortened folder holding only its name.c9s, a made home before the
//! object moved in) is never moved into, out of or to staging, nor removed. A folder
//! delete's content folder is no node: its path comes from the record's ID, which no other
//! folder has, and a resume removes it there by rmdir, which acts only when it is empty,
//! after its backup, if there, is proven by its bytes; the first-level folder above it
//! stays, emptied or not, as every Larsal write leaves it (F-1264). A resume never
//! moves a move's nodes: the record ends Done when the target holds its proven object and
//! no node is at the source; Aborted when the target place holds no node at all and the
//! source still holds the proven object (the move never ran; a one-step file move, which
//! records no digest, when its source still holds a file); and otherwise nothing changes,
//! the record waits for review (Pending) and every unlock answers Uncertain, a three-step
//! move cut after its object moved included (its emptied old node stays in the tree). After
//! a Done, an emptied old node in the staging folder stays too (Uncertain). A three-step
//! file move (a shortened name at either end) proves its file by the digest its record
//! holds. A crash, or a stop whose Aborted seal fails (that stop puts nothing back and
//! answers Uncertain), leaves a record unfinished; the next unlock ends it (FIL-06.7). An
//! unlock's record resume runs inside the unlock, before the folder is returned, and asks
//! the unlock's control before each record and after each block of 1 MiB it reads: a lock or
//! a Cancel ends it there, the folder's keys go at once, and the record in hand and those
//! after it wait for the next unlock (C2-11). Only the key derivation before it, one scrypt
//! call, runs to its end. Storage decides how long a file is and can let it grow while it is
//! read, so no loop here ends only at a file's end (C2-01): a whole-file hash, comparison or
//! copy stops as soon as more came than the length the file had when it was opened, and a
//! resume reads only an object with the length of one of the record's own copies, or, to
//! order a stopped Keep Both, the version at the user's name up to 1 GiB. These loops under
//! one turn ask before each step: each store
//! call; each chunk of a write; each block of 1 MiB of a whole-file hash or comparison;
//! each entry of a folder's names (the collision scan of a create, a new folder, a rename or a
//! move; the add's preflight and Keep Both); each name of the add's preflight batch, as many as
//! the user chose; each row of a listing page; each name the recovery store's read takes, and
//! each record; each folder and each entry of the ID walk of a delete or a move; each item
//! of a tree delete's survey and of its removals. These reads ask before they start, not
//! inside, and each is bounded: one OS read of one folder's names, names only, at most
//! 10,001 names before a scan (`MAX_CHILDREN` + 1) or 10,002 at a listing's start and at
//! each folder of the ID walk and of a delete's survey (`MAX_CHILDREN` + 2), measured
//! 2026-12-05 14:19:44 to 14:19:45 +03, load 12.11 8.55 7.29, on the charger at 100% and
//! charged, powermode 0 (five reads each, fastest, median and slowest): 3.5, 3.6 and 3.9 ms
//! for 10,001 names and 3.4, 3.6 and 3.7 ms for 10,002; the reads of at most 17 names (a
//! resume's look at what a record's staging folder holds), 9 (an entry's own marker names,
//! a record's own files), 3 (the backup checks, and a cleanup step's proof of a folder's
//! whole listing: one past the at most 2 inner names it recorded) or 1 (a new folder's
//! emptiness check). One record's resume, a 4 MiB create stopped after its stage, took
//! 14.49, 13.18 and 12.81 ms (measured 2026-12-05 14:19:45 to 14:19:46 +03, load 12.11 8.55
//! 7.29, on the charger at 100% and charged, powermode 0). What a call collects under its
//! turn as the user chose it or as
//! large as the vault is, is held from before the turn and freed after the turn ends, so a
//! wipe never waits for that free: the add preflight's folded names (the folder's, then
//! each free chosen name) and its answers; the ID walk's IDs found and folders still to
//! read (a folder delete, a tree delete, a folder move); a tree delete's folders entered,
//! its items in removal order and each open folder's names still to look at; the recovery
//! listing's store names and records. They are kept in linked lists and B-trees, which grow
//! one small node at a time, and the answers in one list sized once before the batch, so no
//! growth frees a large buffer under the turn either. What a call still frees under its
//! turn is bounded by one step, measured in round 7 with the app's zeroing allocator (best
//! of 21; 2026-11-23 08:48:07 to 08:48:08 +03, load 8.89 11.05 10.41, on the charger at 74%
//! and charging, powermode 0): one folder's names as one read takes them, after that
//! folder's look or at a stop in it (0.113 ms for 10,001 or 10,002 names of 78 bytes), and
//! the read's own growth to that count (0.037 to 0.040 ms); a listing page of at most 256
//! rows at a stop (0.010 ms); the block buffers of a hash, copy or byte comparison, at most
//! two of 1 MiB (0.004 ms each); one entry's own values (under 0.0001 ms); one list or tree
//! node as an item leaves it (under 0.0001 ms for one ID leaving a list of 100,000). So a
//! wipe waits at most for the store call or the chunk, block, name or entry in hand (a
//! journal save or a record's discard is one store call), for one such read and the free of
//! its names, or for an OS call already issued, and then for the stopped call's cleanup
//! (the seal, at most `MAX_PUT_BACKS` (6) put backs and the staging folder's close);
//! for the ledger's lock it waits at most one 50 ms step, since that wait asks before each
//! try and ends after 2 s with MSG-FOLDER-BUSY; and never for an earlier cancelled write's
//! leftovers, which go before the next call's turn. Each of these is a count of OS calls,
//! not a time: the slowest is a sync, which on the Mac is `fcntl(F_FULLFSYNC)` (Rust's
//! `File::sync_all`) and asks the drive to flush its cache, and Larsal sets no bound on it.
//! The times below are measured, not limits. This round, on round 10's code, over every
//! lock point of 65 calls, a revoke from a seam just before each (the crate's sweep on one
//! thread, dev test profile; printed, not asserted; measured 2026-12-05 14:20:01 to
//! 14:24:45 +03, load 12.72 8.85 7.42 then 11.83 9.62 8.12, on the charger at 100% and
//! charged, powermode 0). Per call, the longest run between two lock points of its whole
//! run: the changes 9.49 to 763.56 ms (the longest 763.56 ms, update a shortened name over
//! a version below, whose test hook's first search for another writer's version with a
//! digest that begins 0000 runs inside its timed run: the test's time, not the product's;
//! the next 26.72 ms); an unlock's resumes 4.94 to 12.32 ms; a read, a listing page, the
//! name scans, the recovery calls and the budget report at most 6.09 ms. Per stop kind,
//! from the revoke to the call's return (the median, a range when the kind has several
//! mixes of cleanup calls, and the longest): no cleanup (a read, a listing, a scan, a
//! resume, a stop before anything was made) 434 stops, median 0.01 ms, longest 0.31 ms; a
//! record and what it made removed, with no seal (its copies, journal, journal scratch and
//! folder) 565 stops, median 0.10 to 0.54 ms, longest 2.13 ms; a capture's scratch copy
//! removed 18 stops, median 0.07 to 0.15 ms, longest 0.17 ms; the seal and the staging
//! folder closed, with no put back 200 stops, median 9.82 to 10.40 ms, longest 203.79 ms;
//! the seal, the put backs (each proven in place first, R1) and the staging folder closed
//! 348 stops, median 10.84 to 41.17 ms, longest 217.59 ms. The two longest stops, 217.59 ms
//! (make a shortened folder, at budget.rs:158) and 203.79 ms (delete a shortened file, at
//! read.rs:84), were one stop each of kinds whose medians were 15.13 and 9.82 ms, each with
//! one seal (two syncs, `fcntl(F_FULLFSYNC)`, which Larsal does not bound); every other
//! stop took at most 54.60 ms. Round 12 (U9), on round 12's code at ac88d10, the stop with
//! the most put backs, `MAX_PUT_BACKS` (6: an update of a shortened name over another
//! writer's version below, on a volume without the swap call), from the revoke at its Done
//! record's ask to the call's return, alone on one thread (dev test profile; five stops;
//! printed, not asserted; measured 2026-12-06 17:45:52 to 17:45:56 +03, load 6.20 6.62
//! 6.71 then 6.82 6.74 6.75, on the battery at 63% and discharging, powermode 2): fastest
//! 65.06 ms, median 75.85 ms, slowest 84.62 ms. Checker 1's rerun at c722d0a, on round 8's
//! code (measured 2026-11-23 16:43:29 to 16:45:31 +03, load 10.04 8.34 9.27 falling to
//! 9.08 8.69 9.30, on the battery at 45 to 44% and discharging, powermode 2): the longest
//! stop 375.60 ms (a
//! file delete stopped at read.rs:76) and 364.83 ms (a shortened new folder stopped at
//! write.rs:872); a recovery discard's longest run between two lock points 15.99 ms; and
//! (measured at 16:43:27 to 16:43:28 +03, load 9.87 8.28 9.26, on the battery at 45% and
//! discharging, powermode 2) `folders_wait_wiped` true 0.44, 3.58 and 42.23 ms after Lock
//! All with 10,003, 100,003 and 1,000,003 item numbers, a wait that grows with the numbers
//! freed after the wipe. Checker 1's round 7 write-stop probe, on round 7's code (measured
//! 2026-11-23 10:06:09 to 10:06:13 +03, load 3.79 5.27 6.29 then 3.65 5.22 6.27, on the
//! battery at 77% and discharging, powermode 2): a create of 4 MiB stopped at its 2nd chunk
//! returned 0.42 ms after it saw the revoke, and at its first sync 12.63 ms; a file delete
//! 8.86 to 9.71 ms; a tree delete of 21 items 9.41 and 9.95 ms; one sync of a small file
//! 3.48 to 23.17 ms; `read_range` of 1 MiB 0.41 to 0.59 ms. Measured in round 7, on round
//! 7's code (dev test profile, 2026-11-23 08:48:16 to 08:53:28 +03, load 9.72 11.15 10.45
//! at the start and 13.43 12.00 11.03 at the end, on the charger at 74 to 79% and charging,
//! powermode 0; printed, not asserted): over 100,000 folder nodes in ten folders (Checker
//! 1's probe), the ID walk of a tree delete alone took 12,043.9 ms over 100,011 folder
//! reads; with a lock at its 2nd, 50,005th and 100,009th folder read, `Vault::lock`
//! returned 3.94, 0.04 and 0.04 ms (the first as it was inside one folder's names-only read
//! of 10,000 names) after it was asked, the delete ending MSG-FOLDER-LOCKED; a recovery
//! listing of 100,000 and of 655,360 records alone took 234.3 and 17,152.3 ms; with a lock
//! at 10, 30, 50 and 80% in, `Vault::lock` returned 0.03, 0.11, 0.02 and 0.02 ms at 100,000
//! records and 0.57, 0.02, 0.05 and 0.09 ms at 655,360 after it was asked. Measured this
//! round (2026-12-05 14:19:47 +03, load 12.11 8.55 7.29, on the charger at 100% and
//! charged, powermode 0; printed, not asserted): with the add's preflight of a batch of
//! chosen names running, `Vault::lock` returned 0.02 to 0.06 ms (1,000, 10,000 and 50,000
//! chosen names into an empty folder and 10,000 into a folder of 2,000 items, the lock
//! asked 5 ms in) after it was asked, the preflight ending Err(Locked) or Ok(1000). Lock
//! Folder waits for that point, wipes the keys and then frees the item numbers before it
//! returns; its wipe counts for quit from before its revoke until the wipe has ended. A
//! pending unlock or create that a lock revokes counts for quit from that revoke until the
//! job ends, so until the keys it made or is making and its password copy are gone,
//! whatever its end (MSG-FOLDER-CANCELLED, a failure, or a folder that opened and was then
//! locked, whose own wipe counts as well), and the end of a job no lock counted gives up no
//! count; a revoked job's key derivation (one scrypt call) runs to its end first, and its
//! record resume to its next block. Quit (MainWindowModel.quit, macos/Larsal/MainWindowModel.swift:323-326)
//! runs Lock All, then waits on the screen thread for every counted wipe and pending job,
//! at most 2 s (`foldersWaitWiped(ms: 2_000)`), then goes on. Measured through the bridge
//! this round (printed, not asserted): with the preflight of a big drop on another thread
//! (measured 2026-12-05 14:19:47 to 14:19:57 +03, load 12.11 8.55 7.29 then 12.00 8.64
//! 7.34, on the charger at 100% and charged, powermode 0), 10,000 files (preflight alone
//! 99.7 to 102.1 ms): Lock All returned in 0.07 to 0.09 ms and `folders_wait_wiped(2000)`
//! was true after 0.00, 0.00, 0.00, 0.00 ms at 40, 60, 75, 90% in (the preflight stopped
//! with MSG-FOLDER-LOCKED at 40%, 60%, 75% in; at 90% it had ended Ok(10000)); 50,000 files
//! (preflight alone 512.1 to 529.7 ms): Lock All returned in 0.07 to 0.08 ms and
//! `folders_wait_wiped(2000)` was true after 0.01, 0.00, 0.00, 0.01 ms at 40, 60, 75, 90%
//! in (the preflight stopped with MSG-FOLDER-LOCKED at 40%, 60%, 75%, 90% in); during a
//! pending unlock of a folder made at the create cost (scrypt N = 2^18, r = 8; measured
//! 2026-12-05 14:19:58 to 14:20:01 +03, load 12.00 8.64 7.34 then 12.72 8.85 7.42, on the
//! charger at 100% and charged, powermode 0), an unlock alone took 379.4, 394.4, 378.8 ms;
//! with quit's path at 10, 50 and 90% of that, `folders_wait_wiped(2000)` was true each
//! time, after 346.9, 172.0, 24.3 ms, the unlock ending MSG-FOLDER-CANCELLED. If the wait
//! runs past 2 s, the process ends before that wipe, and its memory goes back to the system
//! unwiped, as at any process end; every view closes and every item number is refused at
//! once either way. (FIL-05.14)

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use larsal_crypto::secret::SecretString;
use larsal_folders::{Entry, Error, Kind, MAX_RANGE, Node, Opened, Phase, Stores, Vault};
use larsal_platform::macos::{create_in, info_in, open_dir, remove_in};
#[cfg(not(test))]
use larsal_platform::macos::{info_of, is_file_in, rename_new_in};
use std::io::ErrorKind;
#[cfg(test)]
use tests::volume::{info_of, is_file_in, rename_new_in};

use crate::session::{LarsalError, Session};
use crate::views::{find, parse_id};

/// The longest path a folder action takes, in bytes.
const MAX_PATH: usize = 4096;
/// The app's local folder stores (recovery copies, scratch, the budget ledger) under
/// Larsal's settings folder (FIL-06.13).
const STORES: &str = "folder-stores";
/// FIL-05's named text route: at most 64 KiB of source text per page.
pub const TEXT_PAGE: u64 = 65_536;
/// Bytes per row of the byte view.
const ROW: usize = 16;
/// The most rows one byte page gives.
const MAX_ROWS: u32 = 256;
/// Rows the crate gives per listing page.
const PAGE: usize = 256;
/// The bytes the kind of an opened file is read from.
const SNIFF: usize = 4096;
/// How the staged name of a Save Out begins (FIL-05.10): it says what a kill left.
const INCOMPLETE: &str = ".larsal-incomplete-";
/// macOS's ENOTSUP (sys/errno.h): exFAT's answer to the rename that never replaces
/// (C1R2-01). The standard library gives it no kind of its own.
const ENOTSUP: i32 = 45;

/// MSG-FOLDER-REPEAT.
pub const REPEAT: &str = "The passwords do not match.";
/// MSG-FOLDER-WEAK.
pub const WEAK: &str =
    "This password may be easy to guess. Anyone with the encrypted folder can test guesses.";

/// A secure field of the folder sheets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FolderSlot {
    /// The folder password: create, or unlock.
    Password,
    /// Its repeat, at create.
    Repeated,
}

/// What the user types in a folder sheet's secure fields, here from the first
/// keystroke: Swift keeps no copy (the file sheet's pattern, S2-04).
#[derive(Default, uniffi::Object)]
pub struct FolderTyped {
    slots: Mutex<[Option<SecretString>; 2]>,
}

#[uniffi::export]
impl FolderTyped {
    /// Empty slots.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The field's whole text after a keystroke; true when it is not empty.
    pub fn set(&self, slot: FolderSlot, text: String) -> bool {
        let filled = !text.is_empty();
        lock(&self.slots)[slot as usize] = filled.then(|| SecretString::new(text));
        filled
    }

    /// The length of the slot's text in characters, for the live length help.
    pub fn length(&self, slot: FolderSlot) -> u32 {
        lock(&self.slots)[slot as usize].as_ref().map_or(0, |s| {
            u32::try_from(s.expose().chars().count()).unwrap_or(u32::MAX)
        })
    }

    /// Every slot goes (a start, a cancel, a lock).
    pub fn clear(&self) {
        *lock(&self.slots) = Default::default();
    }

    /// FIL-05.3's live help: both fields filled and the same.
    pub fn matches(&self) -> bool {
        let slots = lock(&self.slots);
        matches!(&*slots, [Some(a), Some(b)] if a.expose() == b.expose())
    }

    /// FIL-05.3's live help: the password rates below Excellent (FIL-01.7).
    pub fn weak(&self) -> bool {
        lock(&self.slots)[FolderSlot::Password as usize]
            .as_ref()
            .is_some_and(|s| weak(s.expose()))
    }
}

impl FolderTyped {
    fn text(&self, slot: FolderSlot) -> SecretString {
        lock(&self.slots)[slot as usize].as_ref().map_or_else(
            || SecretString::new(String::new()),
            |s| SecretString::from(s.expose()),
        )
    }
}

/// Which named phase a folder operation is in (FIL-05.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FolderStep {
    /// The key derivation of an unlock.
    Unlocking,
    /// The key derivation and first files of a new folder.
    Creating,
    /// Preparing encrypted copy.
    Preparing,
    /// Checking file.
    Checking,
    /// Adding encrypted file.
    Adding,
    /// Saving readable copy.
    SavingCopy,
    /// A delete.
    Deleting,
}

impl FolderStep {
    fn code(self) -> u8 {
        self as u8
    }

    fn of(code: u8) -> Self {
        [
            Self::Unlocking,
            Self::Creating,
            Self::Preparing,
            Self::Checking,
            Self::Adding,
            Self::SavingCopy,
            Self::Deleting,
        ]
        .get(usize::from(code))
        .copied()
        .unwrap_or(Self::Preparing)
    }
}

/// How a folder operation ended.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FolderEnd {
    /// It did what it was asked.
    Done,
    /// It stopped: FIL-06's message id and its fixed text.
    Failed {
        /// MSG-FOLDER-*.
        id: String,
        /// The fixed text.
        text: String,
    },
}

/// Where a folder operation is.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FolderProgress {
    /// The named phase.
    pub step: FolderStep,
    /// Bytes done in this phase.
    pub done: u64,
    /// Bytes of this phase, 0 when unknown.
    pub total: u64,
    /// Files of a batch already added, or items a delete already removed.
    pub completed: u32,
    /// The end, once there is one.
    pub end: Option<FolderEnd>,
    /// True once the worker is over.
    pub finished: bool,
}

/// What starting a folder operation did.
#[derive(Debug, uniffi::Enum)]
pub enum FolderStart {
    /// It runs.
    Started {
        /// Its job.
        job: Arc<FolderJob>,
    },
    /// Refused before anything began, in fixed words.
    Refused {
        /// MSG-FOLDER-*.
        id: String,
        /// The fixed text.
        text: String,
    },
}

/// What a short change did: a new folder or a rename.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FolderOutcome {
    /// Done; the item's number.
    Done {
        /// The new handle.
        item: u64,
    },
    /// Refused, in fixed words.
    Failed {
        /// MSG-FOLDER-*.
        id: String,
        /// The fixed text.
        text: String,
    },
}

/// What a row is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FolderKind {
    /// A file.
    File,
    /// A folder.
    Folder,
    /// A link, an unknown or invalid node, or a name that is not safe here: listed,
    /// never opened (FIL-06.2).
    Other,
}

/// One listed item (FIL-05.5).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FolderRow {
    /// Its opaque number for this unlock.
    pub item: u64,
    /// The clean name, empty for an item whose name did not prove itself.
    pub name: String,
    /// What it is.
    pub kind: FolderKind,
    /// The plaintext size of a file.
    pub size: Option<u64>,
    /// When storage says it changed, seconds since 1970: an untrusted observation.
    pub stored: Option<i64>,
}

/// How an opened file is shown (FIL-05.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FolderViewKind {
    /// Readable text, a page at a time.
    Text,
    /// An image, through a direct data provider.
    Image,
    /// A PDF, through a direct data provider.
    Pdf,
    /// Offsets and bytes.
    Binary,
}

/// One page of text.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FolderTextPage {
    /// At most [`TEXT_PAGE`] bytes of source, cut at a character.
    pub text: String,
    /// Where the next page starts, if there is one.
    pub next: Option<u64>,
}

/// One row of the byte view.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FolderByteRow {
    /// The offset of its first byte.
    pub offset: u64,
    /// Its bytes in hex, two digits each, one space between.
    pub hex: String,
    /// Its printable bytes, a dot for the others.
    pub text: String,
}

/// A running folder operation.
#[derive(Debug, uniffi::Object)]
pub struct FolderJob {
    job: Arc<Job>,
}

#[uniffi::export]
impl FolderJob {
    /// Where it is.
    pub fn progress(&self) -> FolderProgress {
        self.job.progress()
    }

    /// Cancel (FIL-05.12): the work stops at its next chunk. Returns at once.
    pub fn revoke(&self) {
        self.job.revoked.store(true, Ordering::SeqCst);
    }

    /// Marks the job, then waits at most `ms` milliseconds for it to end; true once
    /// it has. Call it off the screen thread.
    pub fn end_within(&self, ms: u64) -> bool {
        self.revoke();
        let until = Instant::now() + Duration::from_millis(ms);
        // ponytail: a 5 ms poll, as the file job's; a condition variable if a quit needs less.
        while !self.job.finished.load(Ordering::SeqCst) {
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }

    /// The folder an unlock or a create opened, once, after it ended Done.
    pub fn take_folder(&self) -> Option<Arc<FolderSession>> {
        lock(&self.job.folder).take()
    }

    /// The view an Open made, after it ended Done.
    pub fn view(&self) -> Option<u64> {
        *lock(&self.job.view)
    }

    /// C2R2-05: a Save Out that ended MSG-FOLDER-UNCERTAIN left its file under its staged
    /// name, as its open handle found it at the end; the window names that place only then.
    pub fn left_staged(&self) -> bool {
        self.job.left.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Default)]
struct Job {
    revoked: AtomicBool,
    finished: AtomicBool,
    step: AtomicU8,
    done: AtomicU64,
    total: AtomicU64,
    completed: AtomicU64,
    end: Mutex<Option<FolderEnd>>,
    folder: Mutex<Option<Arc<FolderSession>>>,
    view: Mutex<Option<u64>>,
    left: AtomicBool,
}

impl Job {
    /// One consistent reading: `finished` first, and the worker stores the end before it.
    fn progress(&self) -> FolderProgress {
        let finished = self.finished.load(Ordering::SeqCst);
        FolderProgress {
            step: FolderStep::of(self.step.load(Ordering::SeqCst)),
            done: self.done.load(Ordering::SeqCst),
            total: self.total.load(Ordering::SeqCst),
            completed: u32::try_from(self.completed.load(Ordering::SeqCst)).unwrap_or(u32::MAX),
            end: lock(&self.end).clone(),
            finished,
        }
    }

    fn set_step(&self, step: FolderStep, total: u64) {
        self.done.store(0, Ordering::SeqCst);
        self.total.store(total, Ordering::SeqCst);
        self.step.store(step.code(), Ordering::SeqCst);
    }

    /// The crate's progress call after each chunk: false stops at that safe point.
    fn control(&self, phase: Phase, bytes: u64) -> bool {
        let step = match phase {
            Phase::Kdf | Phase::Resume => FolderStep::of(self.step.load(Ordering::SeqCst)),
            Phase::Delete => FolderStep::Deleting,
            Phase::Capture => FolderStep::Preparing,
            Phase::Validate => FolderStep::Checking,
            Phase::Write => FolderStep::SavingCopy,
            Phase::Encrypt => FolderStep::Adding,
        };
        if self.step.load(Ordering::SeqCst) != step.code() {
            self.step.store(step.code(), Ordering::SeqCst);
        }
        match phase {
            // Counts, not bytes: the records asked about, the items already gone.
            Phase::Resume => {}
            Phase::Delete => self.completed.store(bytes, Ordering::SeqCst),
            _ => self.done.store(bytes, Ordering::SeqCst),
        }
        #[cfg(test)]
        if bytes > 0 {
            let hook = lock(&AT_CHUNK).take();
            if let Some(hook) = hook {
                hook(self);
            }
        }
        !self.revoked.load(Ordering::SeqCst)
    }
}

/// Jobs that unlock or create, until they end: their session's locks revoke them.
static PENDING: Mutex<Vec<Pending>> = Mutex::new(Vec::new());
/// Every open folder: its session's Lock All and quit lock it.
static OPEN: Mutex<Vec<Weak<Inner>>> = Mutex::new(Vec::new());

/// Whose a folder is: the session that opened it, and the vault whose entry gave its
/// password, if one did. Only these lock it, as for a file job (FIL-02.14).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner {
    session: usize,
    vault: Option<u64>,
}

/// An unlock or create that has not ended. `counted`: a lock revoked it, and quit's wait
/// counts it in WIPING until it ends, so until the keys it made or is making and its
/// password copy are gone (C1R5-03).
struct Pending {
    job: Weak<Job>,
    by: Owner,
    counted: bool,
}

/// Test-only: runs once in an add, after a file of the batch is in, or in a Save Out, once
/// its copy has the chosen name.
#[cfg(test)]
type Hook = Box<dyn FnOnce(&Job) + Send>;
#[cfg(test)]
static AFTER_FILE: Mutex<Option<Hook>> = Mutex::new(None);
/// Test-only: runs once in an unlock or create, before its stores open and its key work.
#[cfg(test)]
static BEFORE_KEYS: Mutex<Option<Hook>> = Mutex::new(None);
/// Test-only: runs once in an unlock or create, after the key work and before OPEN.
#[cfg(test)]
static AFTER_KEYS: Mutex<Option<Hook>> = Mutex::new(None);
/// Test-only: runs once in an unlock or create, after its folder is in OPEN and before
/// the job ends (C1R5-03).
#[cfg(test)]
static AFTER_OPEN: Mutex<Option<Hook>> = Mutex::new(None);
/// Test-only: runs once in an unlock or create that a lock revoked, after its keys are
/// wiped and before the job ends (C1R6-03).
#[cfg(test)]
static AFTER_WIPE: Mutex<Option<Hook>> = Mutex::new(None);
/// Test-only: runs once in an Open, after its view is in and before the lock check.
#[cfg(test)]
static AFTER_VIEW: Mutex<Option<Hook>> = Mutex::new(None);
/// Test-only: runs once in an Open, after its first bytes are read and before its view
/// is in (C1R2-06).
#[cfg(test)]
static BEFORE_VIEW: Mutex<Option<Hook>> = Mutex::new(None);
/// Test-only: runs once in a Save Out, after its new file is made and before the write
/// (C2R3-B).
#[cfg(test)]
static BEFORE_WRITE: Mutex<Option<Hook>> = Mutex::new(None);
/// Test-only: a Save Out's next write ends with this error, as on a disk that filled.
#[cfg(test)]
static WRITE_ENDS: Mutex<Option<Error>> = Mutex::new(None);
/// Test-only: runs once in a stopped Save Out, between its look at the copy's name before
/// the emptying and its look after (C1R3-06).
#[cfg(test)]
static BETWEEN_LOOKS: Mutex<Option<Hook>> = Mutex::new(None);
/// Test-only: runs once in any job, at the first chunk that reports bytes, inside the
/// crate's call and so inside its turn on the keys (C1R4-03).
#[cfg(test)]
static AT_CHUNK: Mutex<Option<Hook>> = Mutex::new(None);
/// Test-only: an unlock reads that resume stopped a record (the crate's own tests make
/// one; C1R2-08).
#[cfg(test)]
static STOPPED: AtomicBool = AtomicBool::new(false);
/// Test-only: an unlock reads that a record waits because the folder's disk has no real
/// swap (R3-4; the crate's own tests prove when).
#[cfg(test)]
static READ_ONLY: AtomicBool = AtomicBool::new(false);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn owner(session: &Session) -> usize {
    std::ptr::from_ref(session).addr()
}

/// FIL-06's id of an error.
fn error_id(e: Error) -> &'static str {
    match e {
        Error::Open => "MSG-FOLDER-OPEN",
        Error::Profile(_) => "MSG-FOLDER-PROFILE",
        Error::Input => "MSG-FOLDER-INPUT",
        Error::Name => "MSG-FOLDER-NAME",
        Error::Exists => "MSG-FOLDER-EXISTS",
        Error::Busy => "MSG-FOLDER-BUSY",
        Error::Changed => "MSG-FOLDER-CHANGED",
        Error::Conflict => "MSG-FOLDER-CONFLICT",
        Error::DeleteConflict => "MSG-FOLDER-DELETE-CONFLICT",
        Error::Recovery => "MSG-FOLDER-RECOVERY",
        Error::Space => "MSG-FOLDER-SPACE",
        Error::Io => "MSG-FOLDER-IO",
        Error::Uncertain => "MSG-FOLDER-UNCERTAIN",
        Error::Locked => "MSG-FOLDER-LOCKED",
        Error::Budget => "MSG-FOLDER-BUDGET",
        Error::Cancelled => "MSG-FOLDER-CANCELLED",
        Error::DeleteCancelled => "MSG-FOLDER-DELETE-CANCELLED",
        Error::Inside => "MSG-FOLDER-INSIDE",
        Error::ReadOnly => "MSG-FOLDER-READ-ONLY",
    }
}

fn failed(e: Error) -> FolderEnd {
    FolderEnd::Failed {
        id: error_id(e).to_owned(),
        text: e.to_string(),
    }
}

fn refused(e: Error) -> FolderStart {
    FolderStart::Refused {
        id: error_id(e).to_owned(),
        text: e.to_string(),
    }
}

fn outcome(e: Error) -> FolderOutcome {
    FolderOutcome::Failed {
        id: error_id(e).to_owned(),
        text: e.to_string(),
    }
}

/// Starts `work` on its own thread; its end is stored before `finished`. A pending job
/// leaves PENDING once `work` has returned, so once all it held is dropped, and before
/// its end shows (C1R5-03).
fn spawn(job: Arc<Job>, work: impl FnOnce(&Arc<Job>) -> FolderEnd + Send + 'static) -> FolderStart {
    let worker = job.clone();
    let started = std::thread::Builder::new()
        .name("larsal-folder".to_owned())
        .spawn(move || {
            let end = work(&worker);
            ended(&worker);
            *lock(&worker.end) = Some(end);
            worker.finished.store(true, Ordering::SeqCst);
        });
    if started.is_err() {
        ended(&job);
        *lock(&job.end) = Some(failed(Error::Io));
        job.finished.store(true, Ordering::SeqCst);
    }
    FolderStart::Started {
        job: Arc::new(FolderJob { job }),
    }
}

/// FIL-01.7: below Excellent.
fn weak(text: &str) -> bool {
    crate::wizard::rate_master(text).is_none_or(|r| r.segments < 4)
}

fn check_path(text: &str) -> Result<PathBuf, LarsalError> {
    if text.len() > MAX_PATH {
        return Err(LarsalError::TooLong);
    }
    Ok(PathBuf::from(text))
}

/// One open encrypted folder (FIL-05.5).
#[derive(uniffi::Object)]
pub struct FolderSession {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for FolderSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FolderSession")
    }
}

struct Inner {
    vault: Vault,
    /// The session that opened it, and the vault whose entry gave the password.
    owner: Owner,
    /// Item numbers: index + 1. Dropped at lock.
    items: Mutex<Vec<Node>>,
    /// Open views (FIL-05.8). Dropped at lock and close.
    views: Mutex<BTreeMap<u64, View>>,
    next_view: AtomicU64,
    locked: AtomicBool,
}

struct View {
    opened: Opened,
    kind: FolderViewKind,
}

impl Inner {
    fn item(&self, node: Node) -> u64 {
        let mut items = lock(&self.items);
        items.push(node);
        u64::try_from(items.len()).unwrap_or(u64::MAX)
    }

    /// Test-only: how many item numbers this folder holds (C2R3-F).
    #[cfg(test)]
    fn items_held(&self) -> usize {
        lock(&self.items).len()
    }

    fn node(&self, item: u64) -> Result<Node, Error> {
        let index = usize::try_from(item.checked_sub(1).ok_or(Error::Changed)?)
            .map_err(|_| Error::Changed)?;
        lock(&self.items).get(index).cloned().ok_or(Error::Changed)
    }

    fn row(&self, entry: Entry) -> FolderRow {
        let stored = self.vault.storage_modified(&entry.node);
        let kind = match (entry.kind, entry.safe, entry.name.is_some()) {
            (Kind::File, true, true) => FolderKind::File,
            (Kind::Dir, true, true) => FolderKind::Folder,
            _ => FolderKind::Other,
        };
        FolderRow {
            name: entry
                .name
                .as_ref()
                .filter(|_| entry.safe)
                .map(|n| n.expose().to_owned())
                .unwrap_or_default(),
            kind,
            size: entry.size.filter(|_| kind == FolderKind::File),
            stored,
            item: self.item(entry.node),
        }
    }

    /// FIL-05.14 at once: the work is revoked, every view closes here, under the views
    /// lock, and every item number is refused at once: the numbers leave their list in one
    /// swap under the items lock, and their memory is freed by the caller after the keys'
    /// wipe (C1R7-03). Nothing here waits for the chunk in hand. True for the call that
    /// locked it first.
    fn revoke(&self) -> (bool, Numbers) {
        let first = !self.locked.swap(true, Ordering::SeqCst);
        self.vault.revoke();
        lock(&self.views).clear();
        let numbers = Numbers(vec![std::mem::take(&mut *lock(&self.items))]);
        #[cfg(test)]
        {
            let hook = lock(&AFTER_REVOKE).take();
            if let Some(hook) = hook {
                hook();
            }
        }
        (first, numbers)
    }

    /// FIL-05.14: revoked at once, then the keys wiped once the chunk in hand ends, then
    /// the item numbers freed, here (C1R7-03). The wipe counts in WIPING from before the
    /// revoke until `Vault::lock` has returned, so quit never finds a revoked folder whose
    /// wipe it does not wait for (C2R3-G, C1R4-04).
    fn lock(&self) {
        wiping();
        let (_, numbers) = self.revoke();
        self.vault.lock();
        #[cfg(test)]
        note_numbers("wipe", 1);
        drop(numbers);
        wiped();
    }
}

/// The item numbers a revoke took out of their folders, freed after the keys' wipe
/// (C1R7-03): one free of every number of a lock, never on the thread that asked for it
/// when the wipe runs on its own.
struct Numbers(Vec<Vec<Node>>);

impl Drop for Numbers {
    fn drop(&mut self) {
        #[cfg(test)]
        if !self.0.is_empty() {
            note_numbers("free", self.0.iter().map(Vec::len).sum());
        }
    }
}

/// Test-only: each free of a lock's item numbers and each key wipe before it, in order,
/// with its thread and count (C1R7-03).
#[cfg(test)]
static NUMBER_EVENTS: Mutex<Vec<(&'static str, String, usize)>> = Mutex::new(Vec::new());

#[cfg(test)]
fn note_numbers(what: &'static str, count: usize) {
    let thread = std::thread::current().name().unwrap_or("").to_owned();
    lock(&NUMBER_EVENTS).push((what, thread, count));
}

/// Key wipes a lock started that wait for a running chunk (C1R2-02), and their end.
static WIPING: Mutex<usize> = Mutex::new(0);
static WIPED: Condvar = Condvar::new();

/// Test-only: runs once at the end of a folder's revoke, in Lock Folder's lock after its
/// wipe is counted and before the wipe (C2R3-G, C1R4-04).
#[cfg(test)]
static AFTER_REVOKE: Mutex<Option<Box<dyn FnOnce() + Send>>> = Mutex::new(None);

/// One more key wipe under way.
fn wiping() {
    let mut left = lock(&WIPING);
    *left = left.saturating_add(1);
}

/// One key wipe ended.
fn wiped() {
    let mut left = lock(&WIPING);
    *left = left.saturating_sub(1);
    WIPED.notify_all();
}

/// Revokes every pending unlock and every open folder whose owner `hit` names, before it
/// returns; it never waits for running work. The revokes come first and OPEN is read
/// after them (see `opening`). The keys of each folder it locked go once its chunk in hand
/// ends, on another thread (FIL-05.12, FIL-05.14: revoked before any question, workers
/// wiped at safe boundaries). A pending job it revokes counts for quit's wait once, until
/// it ends (C1R5-03).
fn lock_where(hit: impl Fn(Owner) -> bool) {
    for pending in lock(&PENDING).iter_mut().filter(|p| hit(p.by)) {
        let Some(job) = pending.job.upgrade() else {
            continue;
        };
        if !pending.counted {
            pending.counted = true;
            wiping();
        }
        job.revoked.store(true, Ordering::SeqCst);
    }
    let open: Vec<_> = lock(&OPEN).iter().filter_map(Weak::upgrade).collect();
    let mut numbers = Numbers(Vec::new());
    let mut locked = Vec::new();
    for folder in open.into_iter().filter(|f| hit(f.owner)) {
        let (first, mut taken) = folder.revoke();
        numbers.0.append(&mut taken.0);
        if first {
            locked.push(folder);
        }
    }
    if locked.is_empty() {
        // No wipe of this call's own: the numbers go here, as the folder's lock already
        // asked frees its own.
        drop(numbers);
    } else {
        wipe_later(locked, numbers);
    }
}

/// A job ended: it leaves PENDING, and its count for quit's wait, if a lock gave it one,
/// goes, once (C1R5-03). Nothing for a job that was never pending.
fn ended(job: &Arc<Job>) {
    let mut pending = lock(&PENDING);
    let Some(at) = pending
        .iter()
        .position(|p| std::ptr::eq(p.job.as_ptr(), Arc::as_ptr(job)))
    else {
        return;
    };
    let gone = pending.swap_remove(at);
    drop(pending);
    if gone.counted {
        wiped();
    }
}

/// Test-only: the pending jobs a lock counted for quit (C1R5-03).
#[cfg(test)]
fn pending_counted() -> usize {
    lock(&PENDING).iter().filter(|p| p.counted).count()
}

/// Wipes the keys of `folders` on a thread of its own, then frees the item numbers their
/// revoke took (C1R7-03); with no thread, here.
fn wipe_later(folders: Vec<Arc<Inner>>, numbers: Numbers) {
    fn wipe(folders: &[Arc<Inner>], numbers: Numbers) {
        for folder in folders {
            folder.vault.lock();
            #[cfg(test)]
            note_numbers("wipe", 1);
        }
        drop(numbers);
        wiped();
    }
    wiping();
    let folders = Arc::new(folders);
    let theirs = Arc::clone(&folders);
    let handed = Arc::new(Mutex::new(Some(numbers)));
    let theirs_numbers = Arc::clone(&handed);
    let spawned = std::thread::Builder::new()
        .name("larsal-folder-lock".to_owned())
        .spawn(move || {
            let numbers = lock(&theirs_numbers)
                .take()
                .unwrap_or_else(|| Numbers(Vec::new()));
            wipe(&theirs, numbers);
        });
    if spawned.is_err() {
        let numbers = lock(&handed).take().unwrap_or_else(|| Numbers(Vec::new()));
        wipe(&folders, numbers);
    }
}

/// FIL-05.14 at quit: waits at most `ms` milliseconds for the key wipes a lock started;
/// true when none is left. The app's quit calls it last, so a folder's keys and what its
/// cancelled writes left go before the process ends.
#[uniffi::export]
#[must_use]
pub fn folders_wait_wiped(ms: u32) -> bool {
    let until = Instant::now() + Duration::from_millis(u64::from(ms));
    let mut left = lock(&WIPING);
    while *left > 0 {
        let Some(wait) = until.checked_duration_since(Instant::now()) else {
            return false;
        };
        left = WIPED
            .wait_timeout(left, wait)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
    true
}

/// FIL-05.14: the session's Lock All, quit, sleep and screen lock lock every folder it
/// opened and stop every unlock it started. Another session's folders are not its own.
pub(crate) fn lock_all(session: &Session) {
    let session = owner(session);
    lock_where(|by| by.session == session);
}

/// A lock or a close of vault `vault` locks every folder whose password it gave.
pub(crate) fn lock_from(session: &Session, vault: u64) {
    let key = Owner {
        session: owner(session),
        vault: Some(vault),
    };
    lock_where(|by| by == key);
}

/// The number of encrypted folders open now, for the lock tests and the window list.
#[uniffi::export]
#[must_use]
pub fn folders_open() -> u32 {
    let mut open = lock(&OPEN);
    open.retain(|w| {
        w.upgrade()
            .is_some_and(|f| !f.locked.load(Ordering::SeqCst))
    });
    u32::try_from(open.len()).unwrap_or(u32::MAX)
}

/// A first unlock or create, on its own thread: the key derivation, then the folder.
fn opening(
    stores: PathBuf,
    by: Owner,
    step: FolderStep,
    run: impl FnOnce(&Stores, &mut dyn FnMut(Phase, u64) -> bool) -> Result<Vault, Error>
    + Send
    + 'static,
) -> FolderStart {
    let job = Arc::new(Job::default());
    job.set_step(step, 0);
    lock(&PENDING).push(Pending {
        job: Arc::downgrade(&job),
        by,
        counted: false,
    });
    spawn(job, move |job| {
        #[cfg(test)]
        if let Some(hook) = lock(&BEFORE_KEYS).take() {
            hook(job);
        }
        let stores = match Stores::open(&stores) {
            Ok(s) => s,
            Err(e) => return failed(e),
        };
        let vault = match run(&stores, &mut |phase, bytes| job.control(phase, bytes)) {
            Ok(v) => v,
            Err(e) => return failed(e),
        };
        #[cfg(test)]
        if let Some(hook) = lock(&AFTER_KEYS).take() {
            hook(job);
        }
        // A revoke that came during the derivation: no session (FIL-05.4). Read under
        // OPEN, which every lock takes after its revoke, so a lock that races this
        // push either stops it here or finds the folder in OPEN (FIL-05.14).
        let mut open = lock(&OPEN);
        if job.revoked.load(Ordering::SeqCst) {
            drop(open);
            vault.lock();
            #[cfg(test)]
            if let Some(hook) = lock(&AFTER_WIPE).take() {
                hook(job);
            }
            return failed(Error::Cancelled);
        }
        let inner = Arc::new(Inner {
            vault,
            owner: by,
            items: Mutex::new(Vec::new()),
            views: Mutex::new(BTreeMap::new()),
            next_view: AtomicU64::new(1),
            locked: AtomicBool::new(false),
        });
        open.retain(|w| w.strong_count() > 0);
        open.push(Arc::downgrade(&inner));
        drop(open);
        #[cfg(test)]
        if let Some(hook) = lock(&AFTER_OPEN).take() {
            hook(job);
        }
        // C1R2-08: a record resume stopped is said at each unlock; the folder opens. R3-4:
        // so is a record that waits because the folder's disk takes no change.
        let read_only = inner.vault.read_only();
        #[cfg(test)]
        let read_only = read_only || READ_ONLY.load(Ordering::SeqCst);
        let stopped = inner.vault.records_stopped();
        #[cfg(test)]
        let stopped = stopped || STOPPED.load(Ordering::SeqCst);
        *lock(&job.folder) = Some(Arc::new(FolderSession { inner }));
        if read_only {
            return failed(Error::ReadOnly);
        }
        if stopped {
            return failed(Error::Uncertain);
        }
        FolderEnd::Done
    })
}

impl Session {
    /// The app's folder stores: `folder-stores` (0700) in Larsal's settings folder, or,
    /// for a memory-only store, in the system's temporary folder.
    fn folder_stores(&self) -> PathBuf {
        self.settings.folder().map_or_else(
            || std::env::temp_dir().join(format!("larsal-{STORES}-{}", std::process::id())),
            |f| f.join(STORES),
        )
    }

    /// A folder this session opens, its password from `vault`'s entry or typed.
    fn owned(&self, vault: Option<u64>) -> Owner {
        Owner {
            session: owner(self),
            vault,
        }
    }
}

#[uniffi::export]
impl Session {
    /// FIL-05.2, FIL-05.3: a new encrypted folder `name` in `parent`, with the password
    /// typed into `typed`, after its repeat matched and, for a weak one, after the
    /// user's consent (`accept_weak`). Never over an existing item. A refusal keeps the
    /// slots, as the secure fields still show them (Use Anyway); a start clears them.
    ///
    /// # Errors
    /// `TooLong` for a path over the limit.
    pub fn folder_create(
        &self,
        parent: String,
        name: String,
        typed: Arc<FolderTyped>,
        accept_weak: bool,
    ) -> Result<FolderStart, LarsalError> {
        let password = typed.text(FolderSlot::Password);
        let repeated = typed.text(FolderSlot::Repeated);
        if password.expose() != repeated.expose() {
            return Ok(FolderStart::Refused {
                id: "MSG-FOLDER-REPEAT".to_owned(),
                text: REPEAT.to_owned(),
            });
        }
        if password.expose().is_empty() {
            return Ok(refused(Error::Input));
        }
        // FIL-01.7: below Excellent asks, with Cancel the default.
        if weak(password.expose()) && !accept_weak {
            return Ok(FolderStart::Refused {
                id: "MSG-FOLDER-WEAK".to_owned(),
                text: WEAK.to_owned(),
            });
        }
        let parent = check_path(&parent)?;
        // One new name in the chosen parent: no separator, no dot names, a disk name.
        if name.is_empty()
            || name.len() > 255
            || name.contains(['/', '\0'])
            || name == "."
            || name == ".."
        {
            return Ok(refused(Error::Name));
        }
        let path = parent.join(name);
        typed.clear();
        Ok(opening(
            self.folder_stores(),
            self.owned(None),
            FolderStep::Creating,
            move |stores, control| Vault::create(&path, &password, stores, control),
        ))
    }

    /// FIL-05.4: unlocks the folder at `path` with the password typed into `typed`.
    ///
    /// # Errors
    /// `TooLong` for a path over the limit.
    pub fn folder_unlock(
        &self,
        path: String,
        typed: Arc<FolderTyped>,
    ) -> Result<FolderStart, LarsalError> {
        let password = typed.text(FolderSlot::Password);
        typed.clear();
        let path = check_path(&path)?;
        Ok(opening(
            self.folder_stores(),
            self.owned(None),
            FolderStep::Unlocking,
            move |stores, control| Vault::unlock(&path, &password, stores, control),
        ))
    }

    /// FIL-05.14 (C1-03): a lock, close or switch of vault `vault` locks every folder
    /// whose password it gave, and stops every unlock it started, before any save or
    /// unlock question; a Cancel at that question leaves them locked.
    pub fn folders_lock_vault(&self, vault: u64) {
        lock_from(self, vault);
    }

    /// FIL-05.14 (C1-03): Lock Everything, an automatic lock and quit lock every folder
    /// this session opened, and stop every unlock it started, before any question.
    pub fn folders_lock_all(&self) {
        lock_all(self);
    }

    /// FIL-05.4, Choose from Vault…: unlocks with the password entry `entry` of the
    /// unlocked vault `vault` keeps. The password is read here, never sent to Swift; a
    /// lock or a close of that vault locks the folder.
    ///
    /// # Errors
    /// `TooLong`; `UnknownVault`, `Locked`, `UnknownEntry`.
    pub fn folder_unlock_entry(
        &self,
        path: String,
        vault: u64,
        entry: String,
    ) -> Result<FolderStart, LarsalError> {
        let path = check_path(&path)?;
        let id = parse_id(&entry, LarsalError::UnknownEntry)?;
        let password = self.with_vault(vault, |v| {
            let e = find(&v.root, id, &mut Vec::new()).ok_or(LarsalError::UnknownEntry)?;
            Ok(SecretString::new(e.value("Password").to_owned()))
        })?;
        Ok(opening(
            self.folder_stores(),
            self.owned(Some(vault)),
            FolderStep::Unlocking,
            move |stores, control| Vault::unlock(&path, &password, stores, control),
        ))
    }
}

impl FolderSession {
    fn run(
        &self,
        step: FolderStep,
        total: u64,
        work: impl FnOnce(&Inner, &Arc<Job>) -> Result<(), Error> + Send + 'static,
    ) -> FolderStart {
        if self.inner.locked.load(Ordering::SeqCst) {
            return refused(Error::Locked);
        }
        let job = Arc::new(Job::default());
        job.set_step(step, total);
        let inner = self.inner.clone();
        // F-436: a cancel is answered at once. What the cancelled write left is on the
        // crate's put-off list and goes only after the answer: when the window asks
        // (`tidy`), at the next change, at lock, or when the folder is dropped.
        spawn(job, move |job| {
            work(&inner, job).map_or_else(failed, |()| FolderEnd::Done)
        })
    }
}

#[uniffi::export]
impl FolderSession {
    /// The top folder's item number.
    ///
    /// # Errors
    /// `Locked`.
    pub fn top(&self) -> Result<u64, LarsalError> {
        let node = self
            .inner
            .vault
            .root_dir()
            .map_err(|_| LarsalError::Locked)?;
        Ok(self.inner.item(node))
    }

    /// FIL-05.5: the rows of folder `dir`, in the crate's order.
    pub fn list(&self, dir: u64) -> Result<Vec<FolderRow>, FolderFailure> {
        let node = self.inner.node(dir)?;
        let mut listing = self.inner.vault.open_listing(&node)?;
        let mut rows = Vec::new();
        loop {
            let page = listing.next_page(PAGE)?;
            if page.is_empty() {
                return Ok(rows);
            }
            rows.extend(page.into_iter().map(|e| self.inner.row(e)));
        }
    }

    /// FIL-05.11: a new folder `name` in `parent`.
    pub fn make_folder(&self, parent: u64, name: String) -> FolderOutcome {
        let made = self
            .inner
            .node(parent)
            .and_then(|p| self.inner.vault.make_dir(&p, &name));
        match made {
            Ok(node) => FolderOutcome::Done {
                item: self.inner.item(node),
            },
            Err(e) => outcome(e),
        }
    }

    /// FIL-05.11: `item` gets the name `name` in folder `parent`.
    pub fn rename(&self, item: u64, parent: u64, name: String) -> FolderOutcome {
        let moved = self.inner.node(item).and_then(|node| {
            let to = self.inner.node(parent)?;
            self.inner.vault.rename(&node, &to, &name)
        });
        match moved {
            Ok(node) => FolderOutcome::Done {
                item: self.inner.item(node),
            },
            Err(e) => outcome(e),
        }
    }

    /// FIL-05.11: deletes `item`: a file at the version read now, an empty folder, or,
    /// with `tree`, a folder and all it holds, after the user reviewed the count. A Cancel
    /// ends it at the next block or item (FIL-05.12); what a tree delete already removed
    /// stays deleted, with its recovery copies, and MSG-FOLDER-DELETE-CANCELLED says so.
    pub fn delete(&self, item: u64, tree: bool) -> FolderStart {
        self.run(FolderStep::Deleting, 0, move |inner, job| {
            let node = inner.node(item)?;
            let control = &mut |p, b| job.control(p, b);
            if node.kind() == Kind::Dir {
                return if tree {
                    inner.vault.delete_tree(&node, control)
                } else {
                    inner.vault.delete_dir(&node, control)
                };
            }
            let base = inner.vault.capture(&node, control)?.digest();
            inner.vault.delete_file(&node, &base, control)
        })
    }

    /// FIL-05.6's preflight: each chosen item's name, type and size, and whether an item
    /// of folder `parent`, or a file chosen before it, has its name, before any copy
    /// starts (C1R2-01). The folder's names are read once (C1R2-04). Nothing is opened
    /// and nothing changes; the add checks each again.
    pub fn add_check(
        &self,
        parent: u64,
        sources: Vec<String>,
    ) -> Result<Vec<FolderAddItem>, FolderFailure> {
        let to = self.inner.node(parent)?;
        let mut items: Vec<FolderAddItem> = sources
            .iter()
            .map(|source| {
                let path = Path::new(source);
                let meta = (source.len() <= MAX_PATH)
                    .then(|| std::fs::symlink_metadata(path).ok())
                    .flatten();
                let (kind, size) = match meta {
                    None => (FolderAddKind::Missing, 0),
                    Some(m) if m.file_type().is_symlink() => (FolderAddKind::Link, 0),
                    Some(m) if m.is_dir() => (FolderAddKind::Folder, 0),
                    Some(m) if m.is_file() => (FolderAddKind::File, m.len()),
                    Some(_) => (FolderAddKind::Special, 0),
                };
                FolderAddItem {
                    name: path
                        .file_name()
                        .and_then(OsStr::to_str)
                        .unwrap_or_default()
                        .to_owned(),
                    kind,
                    size,
                    taken: false,
                }
            })
            .collect();
        let files: Vec<&str> = items
            .iter()
            .filter(|i| i.kind == FolderAddKind::File)
            .map(|i| i.name.as_str())
            .collect();
        let free = self.inner.vault.names_free(&to, &files)?;
        let files = items.iter_mut().filter(|i| i.kind == FolderAddKind::File);
        for (item, free) in files.zip(free) {
            match free {
                Ok(free) => item.taken = !free,
                Err(Error::Name) => item.kind = FolderAddKind::BadName,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(items)
    }

    /// FIL-05.6: adds the chosen files into folder `parent`, one at a time: regular local
    /// files only, originals unchanged. A batch that stops keeps what was added. With
    /// `keep_both`, a file whose name is taken gets the first free "name 2.ext",
    /// "name 3.ext", …; without it, a taken name stops the batch, nothing replaced.
    pub fn add(&self, parent: u64, sources: Vec<String>, keep_both: bool) -> FolderStart {
        if sources.iter().any(|s| s.len() > MAX_PATH) {
            return refused(Error::Input);
        }
        self.run(FolderStep::Adding, 0, move |inner, job| {
            let to = inner.node(parent)?;
            for source in sources {
                let path = PathBuf::from(source);
                let name = path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .ok_or(Error::Name)?
                    .to_owned();
                let name = if keep_both {
                    inner.vault.kept_name(&to, &name)?
                } else {
                    SecretString::new(name)
                };
                let mut file = larsal_platform::macos::open_regular_nofollow(&path)
                    .map_err(|_| Error::Input)?;
                let size = file.metadata().map_err(|_| Error::Io)?.len();
                job.set_step(FolderStep::Adding, size);
                inner
                    .vault
                    .create_file(&to, name.expose(), &mut file, size, &mut |p, b| {
                        job.control(p, b)
                    })?;
                job.completed.fetch_add(1, Ordering::SeqCst);
                #[cfg(test)]
                if let Some(hook) = lock(&AFTER_FILE).take() {
                    hook(job);
                }
            }
            Ok(())
        })
    }

    /// FIL-05.10: a readable copy of `item` as the new file `name` in `folder`, after the
    /// whole file is proven. Never over an existing file; a copy that fails goes, and a
    /// copy whose removal is not proven is MSG-FOLDER-UNCERTAIN (C2R3-B); its sync is its
    /// commit, asked under the job's turn: a lock before it removes the copy, and a lock
    /// after it keeps the complete copy (FIL-02.13) and the job ends Done (C1R8-09). It is
    /// written beside `name` under a staged name of its own ([`INCOMPLETE`]) and gets
    /// `name` only once it is whole and durable, by a rename that never replaces (C2-08):
    /// a kill leaves at most the staged file. A volume without that rename (exFAT) gets the
    /// copy at `name` made new instead, so a kill there can leave part of it at `name`
    /// (C1R2-01). A stop empties the copy through its handle first, wherever it is, and
    /// removes a name only while its handle finds the copy there (C2R2-01).
    pub fn save_out(&self, item: u64, folder: String, name: String) -> FolderStart {
        if folder.len() > MAX_PATH || name.is_empty() || name.contains('/') {
            return refused(Error::Name);
        }
        self.run(FolderStep::Preparing, 0, move |inner, job| {
            let node = inner.node(item)?;
            let control = &mut |p, b| job.control(p, b);
            let proven = inner.vault.capture(&node, control)?.validate(control)?;
            job.set_step(FolderStep::SavingCopy, proven.plain_len());
            let dir = open_dir(Path::new(&folder)).map_err(|_| Error::Io)?;
            let name = OsStr::new(&name);
            // Refused before a byte is written; the rename below refuses a later one.
            if info_in(&dir, name).is_ok() {
                return Err(Error::Exists);
            }
            // C1R2-01: the copy is judged by its open handle at each look, as larsal-files'
            // finish does, never by an identity taken while it was empty: FAT32 and exFAT
            // give an empty file a placeholder inode until its first byte.
            let holds =
                |at: &OsStr, out: &std::fs::File| is_file_in(&dir, at, out).is_ok_and(|b| b);
            let (first, staged) = (staged_name()?, staged_name()?);
            let (first, staged) = (OsStr::new(&first), OsStr::new(&staged));
            let mut out = create_in(&dir, first, 0o600).map_err(|_| Error::Io)?;
            // The volume is asked for the rename that never replaces, with the empty staged
            // file. Where it has none (exFAT answers 45), the copy is made at `name` itself,
            // made new as round 1 did, so a file there is never replaced; a kill there can
            // leave part of the copy at `name`, that volume's limit (FIL-05.10).
            let asked = rename_new_in(&dir, first, &dir, staged);
            if asked.is_err() && holds(first, &out) {
                let _ = remove_in(&dir, first);
            }
            let (at, direct) = match asked {
                Ok(()) => (staged, false),
                Err(e)
                    if e.raw_os_error() == Some(ENOTSUP) || e.kind() == ErrorKind::Unsupported =>
                {
                    out = create_in(&dir, name, 0o600).map_err(|e| match e.kind() {
                        ErrorKind::AlreadyExists => Error::Exists,
                        _ => Error::Io,
                    })?;
                    (name, true)
                }
                Err(_) => return Err(Error::Io),
            };
            #[cfg(test)]
            if let Some(hook) = lock(&BEFORE_WRITE).take() {
                hook(job);
            }
            // C1R8-09: the copy's sync is its commit, asked under the job's turn.
            let written = proven.save_to(&mut out, control);
            #[cfg(test)]
            let written = lock(&WRITE_ENDS).take().map_or(written, Err);
            let saved = written.and_then(|_| {
                if direct {
                    return Ok(());
                }
                rename_new_in(&dir, at, &dir, name).map_err(|e| match e.kind() {
                    ErrorKind::AlreadyExists => Error::Exists,
                    _ => Error::Io,
                })
            });
            if let Err(cause) = saved {
                // C2R2-01: emptied first through its own handle, whatever name holds it now
                // (FIL-03.9), so one that cannot go holds no readable byte; its name goes
                // only while that name still holds it, by a look before the emptying and one
                // after: on FAT32 and exFAT every empty file has one placeholder identity,
                // so only the look while the copy has its bytes tells it from another
                // program's empty file at that name.
                let held = holds(at, &out);
                let emptied = out.set_len(0).is_ok();
                #[cfg(test)]
                if let Some(hook) = lock(&BETWEEN_LOOKS).take() {
                    hook(job);
                }
                let removed = held && holds(at, &out) && remove_in(&dir, at).is_ok();
                // C2R3-B: gone only when that file has no name left, or was emptied and its
                // name went (FAT32 and exFAT go on counting one link); any other end of a
                // stop (Cancel, space, a write error, a lock) is uncertain.
                if emptied && removed || info_of(&out).is_ok_and(|i| i.nlink == 0) {
                    return Err(cause);
                }
                // C2R2-05: the window names the staged file only where its handle finds it.
                job.left
                    .store(!direct && held && holds(at, &out), Ordering::SeqCst);
                return Err(Error::Uncertain);
            }
            #[cfg(test)]
            if let Some(hook) = lock(&AFTER_FILE).take() {
                hook(job);
            }
            // As FIL-03.9: the name made durable, judged by no one, as the copy is whole;
            // then the name still the copy's, or the save is not proven.
            let _ = dir.sync_all();
            if holds(name, &out) {
                Ok(())
            } else {
                Err(Error::Uncertain)
            }
        })
    }

    /// FIL-05.7: opens `item` for a first-party view, after the whole file is proven.
    /// The job's [`FolderJob::view`] names it.
    pub fn open(&self, item: u64) -> FolderStart {
        self.run(FolderStep::Preparing, 0, move |inner, job| {
            let node = inner.node(item)?;
            let control = &mut |p, b| job.control(p, b);
            let opened = inner
                .vault
                .capture(&node, control)?
                .validate(control)?
                .keep_open();
            let head = inner.vault.read_range(&opened, 0, SNIFF)?;
            let kind = kind_of(head.expose(), opened.plain_len());
            #[cfg(test)]
            if let Some(hook) = lock(&BEFORE_VIEW).take() {
                hook(job);
            }
            let id = inner.next_view.fetch_add(1, Ordering::SeqCst);
            lock(&inner.views).insert(id, View { opened, kind });
            #[cfg(test)]
            if let Some(hook) = lock(&AFTER_VIEW).take() {
                hook(job);
            }
            // C1-08: a lock sets its flag, then clears every view. One whose flag this read
            // misses clears this view after it; one it sees, the view goes here. Either
            // way no handle is left in a locked folder.
            if inner.locked.load(Ordering::SeqCst) {
                lock(&inner.views).remove(&id);
                return Err(Error::Locked);
            }
            *lock(&job.view) = Some(id);
            Ok(())
        })
    }

    /// How view `view` is shown; `None` once it is closed.
    pub fn view_kind(&self, view: u64) -> Option<FolderViewKind> {
        lock(&self.inner.views).get(&view).map(|v| v.kind)
    }

    /// The plaintext size of view `view`.
    pub fn view_size(&self, view: u64) -> Option<u64> {
        lock(&self.inner.views)
            .get(&view)
            .map(|v| v.opened.plain_len())
    }

    /// A text page of view `view` from `offset` (FIL-05.7): at most [`TEXT_PAGE`] bytes,
    /// cut before a character that does not end in it.
    pub fn view_text(&self, view: u64, offset: u64) -> Option<FolderTextPage> {
        let views = lock(&self.inner.views);
        let v = views.get(&view)?;
        let bytes = self
            .inner
            .vault
            .read_range(&v.opened, offset, usize::try_from(TEXT_PAGE).ok()?)
            .ok()?;
        let bytes = bytes.expose();
        let good = match std::str::from_utf8(bytes) {
            Ok(_) => bytes.len(),
            Err(e) if e.error_len().is_none() => e.valid_up_to(),
            Err(_) => return None,
        };
        let text = std::str::from_utf8(bytes.get(..good)?).ok()?.to_owned();
        let end = offset.checked_add(u64::try_from(good).ok()?)?;
        Some(FolderTextPage {
            text,
            next: (end < v.opened.plain_len() && good > 0).then_some(end),
        })
    }

    /// Rows of the byte view of view `view` from `offset` (FIL-05.7): at most 256 rows
    /// of 16 bytes, none past the end.
    pub fn view_bytes(&self, view: u64, offset: u64, rows: u32) -> Vec<FolderByteRow> {
        let views = lock(&self.inner.views);
        let Some(v) = views.get(&view) else {
            return Vec::new();
        };
        let want = usize::try_from(rows.min(MAX_ROWS)).unwrap_or(0) * ROW;
        let Ok(bytes) = self.inner.vault.read_range(&v.opened, offset, want) else {
            return Vec::new();
        };
        bytes
            .expose()
            .chunks(ROW)
            .zip((0u64..).map(|i| offset.saturating_add(i * ROW as u64)))
            .map(|(chunk, at)| FolderByteRow {
                offset: at,
                hex: chunk
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                text: chunk
                    .iter()
                    .map(|b| {
                        if b.is_ascii_graphic() || *b == b' ' {
                            char::from(*b)
                        } else {
                            '.'
                        }
                    })
                    .collect(),
            })
            .collect()
    }

    /// Exact bytes of view `view` for an image or PDF data provider (FIL-05.7): at most
    /// one page of the crate, none past the end; `None` once the view is closed or the
    /// folder is locked, so a late callback releases nothing.
    pub fn view_range(&self, view: u64, offset: u64, len: u32) -> Option<Vec<u8>> {
        let views = lock(&self.inner.views);
        let v = views.get(&view)?;
        let len = usize::try_from(len).ok()?.min(MAX_RANGE);
        let bytes = self.inner.vault.read_range(&v.opened, offset, len).ok()?;
        Some(bytes.expose().to_vec())
    }

    /// FIL-05.8: closes view `view`: its proven copy's handle goes, and nothing more of
    /// it can be read.
    pub fn close_view(&self, view: u64) {
        lock(&self.inner.views).remove(&view);
    }

    /// The views open now (FIL-05.8, Opened Files).
    pub fn open_views(&self) -> u32 {
        u32::try_from(lock(&self.inner.views).len()).unwrap_or(u32::MAX)
    }

    /// Lock Folder (FIL-05.14): every view closes, every number goes, the keys are wiped.
    /// It waits for the chunk in hand: call it off the screen thread.
    pub fn lock(&self) {
        self.inner.lock();
    }

    /// What cancelled writes left goes now (F-436): the window asks once it showed the
    /// cancel's answer, off the screen thread. False when a staging folder held something
    /// this session did not make: that stays (MSG-FOLDER-UNCERTAIN).
    pub fn tidy(&self) -> bool {
        self.inner.vault.tidy().is_ok()
    }

    /// True once locked.
    pub fn locked(&self) -> bool {
        self.inner.locked.load(Ordering::SeqCst)
    }
}

/// A folder call that failed, in fixed words.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum FolderFailure {
    /// MSG-FOLDER-* and its text.
    Failed {
        /// MSG-FOLDER-*.
        id: String,
        /// The fixed text.
        text: String,
    },
}

impl std::fmt::Display for FolderFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed { text, .. } => f.write_str(text),
        }
    }
}

impl std::error::Error for FolderFailure {}

impl From<Error> for FolderFailure {
    fn from(e: Error) -> Self {
        Self::Failed {
            id: error_id(e).to_owned(),
            text: e.to_string(),
        }
    }
}

/// What a chosen item is to an add (FIL-05.6's preflight).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FolderAddKind {
    /// A regular local file: it is added.
    File,
    /// A folder or a package: not added (the folder-tree import is not built yet).
    Folder,
    /// A symbolic link: never followed, never added.
    Link,
    /// A device, FIFO, socket or other special file: never added.
    Special,
    /// Gone, or not there to read.
    Missing,
    /// A file whose name is not safe in this folder (FIL-06.2).
    BadName,
}

/// One chosen item, checked before any copy starts (FIL-05.6).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FolderAddItem {
    /// The last part of its path.
    pub name: String,
    /// What it is to the add.
    pub kind: FolderAddKind,
    /// A file's size in bytes, else 0.
    pub size: u64,
    /// An item of the target folder has this name, as the disk may see it.
    pub taken: bool,
}

/// A Save Out's staged name: [`INCOMPLETE`] and 32 random hex digits, nothing of the file's.
fn staged_name() -> Result<String, Error> {
    let mut id = [0u8; 16];
    larsal_crypto::random::fill(&mut id).map_err(|_| Error::Io)?;
    Ok(format!("{INCOMPLETE}{:032x}", u128::from_be_bytes(id)))
}

/// How an opened file is shown, from its first bytes: a PDF, PNG, JPEG or GIF by its
/// signature, text when the bytes are UTF-8 with no NUL, else bytes.
fn kind_of(head: &[u8], size: u64) -> FolderViewKind {
    if head.starts_with(b"%PDF-") {
        return FolderViewKind::Pdf;
    }
    if head.starts_with(&[0x89, b'P', b'N', b'G'])
        || head.starts_with(&[0xFF, 0xD8, 0xFF])
        || head.starts_with(b"GIF8")
    {
        return FolderViewKind::Image;
    }
    let text = match std::str::from_utf8(head) {
        Ok(_) => true,
        // A character cut by the end of the sniffed bytes.
        Err(e) => e.error_len().is_none() && (head.len() as u64) < size,
    };
    if text && !head.contains(&0) {
        FolderViewKind::Text
    } else {
        FolderViewKind::Binary
    }
}

#[cfg(test)]
mod tests;

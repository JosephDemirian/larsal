//! Tests that reach seams: faults, crash points, the KDF count.

#[path = "../../tests/common/mod.rs"]
pub(crate) mod common;

mod changes;
mod content_rules;
mod custody;
mod held;
mod lock_points;
mod matrix;
mod metadata;
mod names_rules;
mod put_back;
mod resume_proof;
mod session;
mod stops;

use crate::{Entry, Kind, Node, Stores, Vault};
use common::{PASSWORD, fresh, make_folder, secret};
use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};

/// The flag (by address) of the pass whose first chunk a worker holds until the test lets
/// it go (FIL-04-T06): an event, never a sleep (F-686).
pub(crate) static HOLD_FIRST: AtomicUsize = AtomicUsize::new(0);
static FIRST_GO: Mutex<bool> = Mutex::new(false);
static FIRST_LET: Condvar = Condvar::new();

/// The flag (by address) whose pass a worker revokes at its first chunk (C1R7-01 (A)(3)),
/// and how many work calls ran on that pass after the flag was set.
pub(crate) static REVOKE_FIRST: AtomicUsize = AtomicUsize::new(0);
pub(crate) static WORK_AFTER: AtomicUsize = AtomicUsize::new(0);

fn targeted(revoked: &AtomicBool) -> bool {
    REVOKE_FIRST.load(Ordering::SeqCst) == std::ptr::from_ref(revoked).addr()
}

/// A worker that sits on the first chunk of the pass a test holds while the others go on,
/// until the test lets it go, at most 30 s (FIL-04-T06); for the pass a test names, it
/// revokes there, on the worker's thread.
pub(crate) fn slow_first_chunk(index: u64, revoked: &AtomicBool) {
    if index == 0 && HOLD_FIRST.load(Ordering::SeqCst) == std::ptr::from_ref(revoked).addr() {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut go = FIRST_GO.lock().unwrap_or_else(PoisonError::into_inner);
        while !*go {
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            go = FIRST_LET
                .wait_timeout(go, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
    if index == 0 && targeted(revoked) {
        revoked.store(true, Ordering::SeqCst);
    }
}

/// Holds the first chunk of the pass of `revoked` (true), or lets it go (false).
pub(crate) fn hold_first(revoked: &AtomicBool, hold: bool) {
    *FIRST_GO.lock().unwrap_or_else(PoisonError::into_inner) = !hold;
    HOLD_FIRST.store(
        if hold {
            std::ptr::from_ref(revoked).addr()
        } else {
            0
        },
        Ordering::SeqCst,
    );
    FIRST_LET.notify_all();
}

/// Counts a work call of the named pass made after its revoke.
pub(crate) fn count_work(revoked: &AtomicBool) {
    if targeted(revoked) && revoked.load(Ordering::SeqCst) {
        WORK_AFTER.fetch_add(1, Ordering::SeqCst);
    }
}

thread_local! {
    pub(crate) static SWAP_UNSUPPORTED: Cell<bool> = const { Cell::new(false) };
    /// The place the stop's next put back uses (U6, round 12): the folder, the name, and
    /// whether the put back empties a folder there (a plant goes inside it).
    pub(crate) static NEXT_PUT_BACK: RefCell<Option<(File, OsString, bool)>> =
        const { RefCell::new(None) };
}

/// Sets the place of the stop's next put back for this thread's test (U6).
pub(crate) fn next_put_back(next: Option<(File, OsString, bool)>) {
    NEXT_PUT_BACK.with(|n| *n.borrow_mut() = next);
}

pub(crate) fn swap_says_unsupported() -> bool {
    SWAP_UNSUPPORTED.with(Cell::get)
}

/// A hand-made folder, opened, with its paths.
pub(crate) struct Fx {
    pub(crate) top: PathBuf,
    pub(crate) path: PathBuf,
    pub(crate) stores_path: PathBuf,
    pub(crate) stores: Stores,
    pub(crate) vault: Vault,
}

pub(crate) fn fx(tag: &str) -> Fx {
    let top = fresh(tag);
    let path = top.join("folder");
    let stores_path = top.join("stores");
    make_folder(&path, PASSWORD);
    let stores = Stores::open(&stores_path).unwrap();
    let vault = Vault::unlock(&path, &secret(PASSWORD), &stores, &mut |_, _| true).unwrap();
    Fx {
        top,
        path,
        stores_path,
        stores,
        vault,
    }
}

impl Fx {
    pub(crate) fn reopen(&mut self) {
        self.vault.lock();
        self.vault = Vault::unlock(&self.path, &secret(PASSWORD), &self.stores, &mut |_, _| {
            true
        })
        .unwrap();
    }

    pub(crate) fn root(&self) -> Node {
        self.vault.root_dir().unwrap()
    }

    pub(crate) fn write(&self, parent: &Node, name: &str, bytes: &[u8]) -> Node {
        self.vault
            .create_file(
                parent,
                name,
                &mut &bytes[..],
                bytes.len() as u64,
                &mut |_, _| true,
            )
            .unwrap()
    }

    pub(crate) fn read(&self, node: &Node) -> Vec<u8> {
        let mut out = Vec::new();
        self.vault
            .read_to(node, &mut out, &mut |_, _| true)
            .unwrap();
        out
    }

    pub(crate) fn digest(&self, node: &Node) -> crate::Digest {
        self.vault.capture(node, &mut |_, _| true).unwrap().digest()
    }

    /// Every row of a folder.
    pub(crate) fn rows(&self, dir: &Node) -> Vec<Entry> {
        let mut listing = self.vault.open_listing(dir).unwrap();
        let mut all = Vec::new();
        loop {
            let page = listing.next_page(256).unwrap();
            if page.is_empty() {
                return all;
            }
            all.extend(page);
        }
    }

    /// (name, kind) of every row, sorted; an invalid row shows as `?`.
    pub(crate) fn names(&self, dir: &Node) -> Vec<(String, Kind)> {
        let mut rows: Vec<_> = self
            .rows(dir)
            .into_iter()
            .map(|r| {
                (
                    r.name
                        .map_or_else(|| "?".to_owned(), |n| n.expose().to_owned()),
                    r.kind,
                )
            })
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    }

    pub(crate) fn find(&self, dir: &Node, name: &str) -> Entry {
        self.vault.lookup(dir, name).unwrap().unwrap()
    }

    pub(crate) fn no_staging_left(&self) -> bool {
        std::fs::read_dir(&self.path).unwrap().all(|e| {
            !e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".larsal-staging-")
        })
    }
}

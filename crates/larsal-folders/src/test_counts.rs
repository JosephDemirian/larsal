//! Tests only: this crate's, and other crates' with the feature `test-counts`, never in a
//! product build (E23-S4). How many times a collision check read every name of a folder,
//! on the calling thread: the add's preflight reads its folder once, however many names
//! it checks (C1R2-04). And which thread last wiped a session's keys: a lock the window
//! calls returns at once, and the wipe runs on a thread of its own (C1R2-02).

use std::cell::Cell;
use std::sync::{Mutex, PoisonError};

thread_local! {
    static NAME_READS: Cell<u64> = const { Cell::new(0) };
}

static WIPED_ON: Mutex<Option<String>> = Mutex::new(None);

/// The reads of a folder's every name on this thread so far.
#[must_use]
pub fn name_reads() -> u64 {
    NAME_READS.with(Cell::get)
}

/// The name of the thread that last wiped a session's keys, if it has one.
#[must_use]
pub fn last_wipe_thread() -> Option<String> {
    WIPED_ON
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

pub(crate) fn count_name_read() {
    NAME_READS.with(|n| n.set(n.get().saturating_add(1)));
}

pub(crate) fn note_wipe() {
    let name = std::thread::current().name().map(str::to_owned);
    *WIPED_ON.lock().unwrap_or_else(PoisonError::into_inner) = name;
}

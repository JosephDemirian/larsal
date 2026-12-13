//! Other crates' tests only (feature `test-tidy-gate`, never in a product build): while
//! held, [`crate::Vault::tidy`] waits here before it removes what cancelled writes left
//! (F-436). larsal-ffi's tests hold it, read a cancel's answer, then open it: a removal
//! that runs before the answer waits here instead, and the test sees it waiting
//! (E23-S4, C1-01).

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

struct Gate {
    held: bool,
    waiting: u32,
}

static GATE: Mutex<Gate> = Mutex::new(Gate {
    held: false,
    waiting: 0,
});
static OPENED: Condvar = Condvar::new();

fn gate() -> MutexGuard<'static, Gate> {
    GATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// From now on a removal waits until [`open`].
pub fn hold() {
    gate().held = true;
}

/// Lets every waiting removal go, and the next ones.
pub fn open() {
    gate().held = false;
    OPENED.notify_all();
}

/// True while a removal waits here.
pub fn waiting() -> bool {
    gate().waiting > 0
}

/// A removal with something to remove passes here first.
pub(crate) fn pass() {
    let mut now = gate();
    if !now.held {
        return;
    }
    now.waiting = now.waiting.saturating_add(1);
    while now.held {
        now = OPENED.wait(now).unwrap_or_else(PoisonError::into_inner);
    }
    now.waiting = now.waiting.saturating_sub(1);
}

//! Test seams: faults and crash points named by a test, compiled out of a product
//! build. With a plan set, the named point fails, and a crash also leaves everything
//! as it stands, the way a power cut would.

#[cfg(not(test))]
use crate::error::Error;

/// A product build has no points.
#[cfg(not(test))]
#[inline(always)]
pub(crate) fn hit(_point: &str) -> Result<(), Error> {
    Ok(())
}

/// A product build never leaves cleanup undone on purpose.
#[cfg(not(test))]
#[inline(always)]
pub(crate) fn crashed() -> bool {
    false
}

/// A product build never fails its random source on purpose.
#[cfg(not(test))]
#[inline(always)]
pub(crate) fn rng_fails() -> bool {
    false
}

#[cfg(test)]
pub(crate) use on::{
    Ev, Mode, NoFlush, OFF_THREAD, Point, answer, at_every_point, at_ledger_step, at_points, clear,
    count_kdf, crash_at, crashed, event, fail_at, fail_rng, freed, freed_items, hit, in_worker,
    kdf_calls, ledger_step, ledger_without_sleep, lock_seen, most_read, note_read, point, record,
    rng_fails, take_answers, take_events, take_ledger_steps, take_ticket, ticket, tickets,
};

#[cfg(test)]
mod on {
    use crate::error::Error;
    use crate::store::Op;
    use std::cell::{Cell, RefCell};
    use std::panic::Location;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// What a test runs at every named point.
    pub(crate) type Hook = Box<dyn FnMut(&str)>;

    /// Where a lock is asked (C1R7-01): before a store call, at a lock check (`still`,
    /// `entry`, `block`, `fwd`), or at a gate's pass, with where that gate was made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Point {
        Ask(Op),
        Check(&'static str),
        Gate(&'static Location<'static>),
    }

    /// What an event is: a forward store call that went on, a cleanup call, a check or
    /// an ask that saw the revoke, or the test's own revoke.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Mode {
        Forward,
        /// A store call before any session (making a folder, opening the stores, reading
        /// a folder's key file): no lock can reach it.
        Setup,
        Undo,
        Seen,
        Revoke,
    }

    /// One event of this thread, with where it was called from.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Ev {
        pub(crate) mode: Mode,
        pub(crate) op: Option<Op>,
        pub(crate) point: Option<Point>,
        pub(crate) at: &'static Location<'static>,
    }

    /// What a test runs at every point where a lock is asked; true revokes there, just
    /// before the flag is read.
    pub(crate) type PointHook = Box<dyn FnMut(Point, &'static Location<'static>) -> bool>;

    /// A handle whose sync does not flush the device (round 15, T1). In this crate's own
    /// test build only, store.rs puts each handle it syncs in one, just before its
    /// `sync_all`, so each sync keeps its place: under the same ask, recorded and failed at
    /// the seam's points as before. Two of the five (`Fwd::sync`, `Undo::sync`) come right
    /// after their own Sync was asked or recorded; the record drop's comes under its Remove
    /// ask, and the two in `commit` under the Journal that `Fwd::journal` asks or `seal`
    /// records (C2R15-01, guarded by tests/rt_attacks.rs). A flush (`F_FULLFSYNC`) costs
    /// about 5 ms on this Mac and the lib's tests make tens of thousands; no test can see
    /// one, as a crash here is the seam's (`crash_at`), never a power cut. The
    /// integration programs (tests/) and larsal-ffi's tests build this crate as a
    /// product build does, with every flush.
    pub(crate) struct NoFlush<F>(pub(crate) F);

    impl<F: std::borrow::Borrow<std::fs::File>> NoFlush<F> {
        /// The handle's status is read (a closed or bad handle still fails); the device
        /// is not flushed.
        pub(crate) fn sync_all(&self) -> std::io::Result<()> {
            self.0.borrow().metadata().map(drop)
        }
    }

    /// Store events made on a pipeline worker, by any test: there must be none.
    pub(crate) static OFF_THREAD: AtomicUsize = AtomicUsize::new(0);

    /// Every gate check's ticket, of any test (C1R8-02): one SeqCst counter.
    static TICKETS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// A gate check takes the next ticket, before it reads the flag, and keeps it for this
    /// thread.
    pub(crate) fn take_ticket() {
        let t = TICKETS.fetch_add(1, Ordering::SeqCst);
        TICKET.with(|c| c.set(Some(t)));
    }

    /// The ticket this thread's last gate check took, if it took one since the last look.
    pub(crate) fn ticket() -> Option<u64> {
        TICKET.with(Cell::take)
    }

    /// How many tickets all threads have taken so far.
    pub(crate) fn tickets() -> u64 {
        TICKETS.load(Ordering::SeqCst)
    }

    thread_local! {
        static PLAN: RefCell<Option<(String, Error, bool)>> = const { RefCell::new(None) };
        static CRASHED: Cell<bool> = const { Cell::new(false) };
        static RNG_FAILS: Cell<bool> = const { Cell::new(false) };
        static KDF_CALLS: Cell<u32> = const { Cell::new(0) };
        static FREED: Cell<usize> = const { Cell::new(0) };
        pub(crate) static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static POINTS: RefCell<Option<PointHook>> = const { RefCell::new(None) };
        static EVENTS: RefCell<Option<Vec<Ev>>> = const { RefCell::new(None) };
        static WORKER: Cell<bool> = const { Cell::new(false) };
        static ANSWERS: RefCell<Vec<(bool, usize)>> = const { RefCell::new(Vec::new()) };
        static LEDGER_STEPS: RefCell<Vec<std::time::Duration>> = const { RefCell::new(Vec::new()) };
        static LEDGER_HOOK: RefCell<Option<LedgerHook>> = const { RefCell::new(None) };
        static LEDGER_RECORD_ONLY: Cell<bool> = const { Cell::new(false) };
        static TICKET: Cell<Option<u64>> = const { Cell::new(None) };
        static MOST_READ: Cell<usize> = const { Cell::new(0) };
    }

    /// One whole read of a small file took `bytes` on this thread.
    pub(crate) fn note_read(bytes: usize) {
        MOST_READ.with(|m| m.set(m.get().max(bytes)));
    }

    /// The most one such read took since the last look: what proves its bound, whatever
    /// length storage gives the file (C2-10).
    pub(crate) fn most_read() -> usize {
        MOST_READ.with(Cell::take)
    }

    /// What a test runs at each step of the ledger's wait, with every step so far.
    pub(crate) type LedgerHook = Box<dyn FnMut(&[std::time::Duration])>;

    /// One step of the ledger's wait (C1R8-10): recorded, then the hook. On a thread whose
    /// test asked for it (`ledger_without_sleep`, `at_ledger_step`) it is recorded instead of
    /// slept, so no test of the wait asserts a time; elsewhere (two instances that take
    /// turns at the ledger, say) it is slept as outside tests.
    pub(crate) fn ledger_step(step: std::time::Duration) {
        if !LEDGER_RECORD_ONLY.with(Cell::get) {
            std::thread::sleep(step);
        }
        let steps = LEDGER_STEPS.with(|s| {
            let mut s = s.borrow_mut();
            s.push(step);
            s.clone()
        });
        LEDGER_HOOK.with(|h| {
            if let Ok(mut hook) = h.try_borrow_mut()
                && let Some(hook) = hook.as_mut()
            {
                hook(&steps);
            }
        });
    }

    /// Runs `hook` at each step of the ledger's wait on this thread.
    pub(crate) fn at_ledger_step(hook: impl FnMut(&[std::time::Duration]) + 'static) {
        ledger_without_sleep();
        LEDGER_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// The ledger's wait on this thread records its steps instead of sleeping them.
    pub(crate) fn ledger_without_sleep() {
        LEDGER_RECORD_ONLY.with(|r| r.set(true));
    }

    /// The ledger wait's steps on this thread since the last look.
    pub(crate) fn take_ledger_steps() -> Vec<std::time::Duration> {
        LEDGER_STEPS.with(|s| std::mem::take(&mut *s.borrow_mut()))
    }

    /// A recovery listing's answer was built (C1R7-02): whether a turn was held, and how
    /// many records it holds.
    pub(crate) fn answer(held: bool, records: usize) {
        ANSWERS.with(|a| a.borrow_mut().push((held, records)));
    }

    /// Every answer built on this thread since the last look.
    pub(crate) fn take_answers() -> Vec<(bool, usize)> {
        ANSWERS.with(|a| std::mem::take(&mut *a.borrow_mut()))
    }

    fn push(ev: Ev) {
        EVENTS.with(|e| {
            if let Some(list) = e.borrow_mut().as_mut() {
                list.push(ev);
            }
        });
    }

    /// Asked at every point where a lock is asked; true when the test revokes there. A
    /// point inside the hook's own run (a lock check the hook asks) is not handed to it.
    pub(crate) fn point(point: Point, at: &'static Location<'static>) -> bool {
        let revoke = POINTS.with(|h| {
            h.try_borrow_mut()
                .is_ok_and(|mut f| f.as_mut().is_some_and(|f| f(point, at)))
        });
        if revoke {
            push(Ev {
                mode: Mode::Revoke,
                op: None,
                point: Some(point),
                at,
            });
        }
        revoke
    }

    /// A check or an ask saw the revoke: the event, then the named point `lock.seen`.
    pub(crate) fn lock_seen(at: &'static Location<'static>) {
        push(Ev {
            mode: Mode::Seen,
            op: None,
            point: None,
            at,
        });
        let _ = hit("lock.seen");
    }

    /// A store call that goes on now.
    pub(crate) fn event(mode: Mode, op: Op, at: &'static Location<'static>) {
        if WORKER.with(Cell::get) {
            OFF_THREAD.fetch_add(1, Ordering::SeqCst);
        }
        push(Ev {
            mode,
            op: Some(op),
            point: None,
            at,
        });
    }

    /// Marks this thread as a pipeline worker: no store call may run here.
    pub(crate) fn in_worker() {
        WORKER.with(|w| w.set(true));
    }

    /// Runs `hook` at every point where a lock is asked on this thread.
    pub(crate) fn at_points(hook: impl FnMut(Point, &'static Location<'static>) -> bool + 'static) {
        POINTS.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// Starts keeping this thread's events.
    pub(crate) fn record() {
        EVENTS.with(|e| *e.borrow_mut() = Some(Vec::new()));
    }

    /// This thread's events since [`record`], which stops keeping them.
    pub(crate) fn take_events() -> Vec<Ev> {
        EVENTS.with(|e| e.borrow_mut().take()).unwrap_or_default()
    }

    /// A held collection's free (C1R6-01): how many items it held is kept for the hook,
    /// then the hook runs at `point`.
    pub(crate) fn freed(point: &str, items: usize) {
        FREED.with(|f| f.set(items));
        let _ = hit(point);
    }

    /// How many items the collection being freed held, for a hook at its point.
    pub(crate) fn freed_items() -> usize {
        FREED.with(Cell::get)
    }

    pub(crate) fn fail_at(point: &str, error: Error) {
        PLAN.with(|p| *p.borrow_mut() = Some((point.to_owned(), error, false)));
    }

    pub(crate) fn crash_at(point: &str) {
        PLAN.with(|p| *p.borrow_mut() = Some((point.to_owned(), Error::Io, true)));
    }

    pub(crate) fn clear() {
        PLAN.with(|p| *p.borrow_mut() = None);
        CRASHED.with(|c| c.set(false));
        RNG_FAILS.with(|c| c.set(false));
        HOOK.with(|h| *h.borrow_mut() = None);
        POINTS.with(|h| *h.borrow_mut() = None);
        EVENTS.with(|e| *e.borrow_mut() = None);
        LEDGER_STEPS.with(|s| s.borrow_mut().clear());
        LEDGER_HOOK.with(|h| *h.borrow_mut() = None);
        LEDGER_RECORD_ONLY.with(|r| r.set(false));
    }

    /// Runs `hook` at every named point of this thread's operations, to change the
    /// world between two steps as another writer would.
    pub(crate) fn at_every_point(hook: impl FnMut(&str) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn fail_rng(fails: bool) {
        RNG_FAILS.with(|c| c.set(fails));
    }

    pub(crate) fn rng_fails() -> bool {
        RNG_FAILS.with(Cell::get)
    }

    pub(crate) fn count_kdf() {
        KDF_CALLS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(crate) fn kdf_calls() -> u32 {
        KDF_CALLS.with(Cell::get)
    }

    pub(crate) fn crashed() -> bool {
        CRASHED.with(Cell::get)
    }

    /// A named point: the hook runs, then the plan. A point inside the hook's own run (as
    /// `lock.seen` of a lock check the hook asks, C1R7-01) is not handed to it again.
    pub(crate) fn hit(point: &str) -> Result<(), Error> {
        HOOK.with(|h| {
            if let Ok(mut hook) = h.try_borrow_mut()
                && let Some(hook) = hook.as_mut()
            {
                hook(point);
            }
        });
        PLAN.with(|p| {
            let mut plan = p.borrow_mut();
            match plan.as_ref() {
                Some((at, error, crash)) if at == point => {
                    let (error, crash) = (*error, *crash);
                    *plan = None;
                    if crash {
                        CRASHED.with(|c| c.set(true));
                    }
                    Err(error)
                }
                _ => Ok(()),
            }
        })
    }
}

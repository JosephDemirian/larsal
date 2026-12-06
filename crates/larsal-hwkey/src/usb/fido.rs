//! The FIDO interface's 64-byte reports (E24-S3d, INT-07.8): output reports
//! go out with IOHIDDeviceSetReport; input reports come in through IOKit's
//! input report callback into a queue of at most 64 reports (any more are
//! dropped and counted). Only an interface with primary usage page `F1D0`
//! and usage `01` is ever opened here, never a keyboard interface, and
//! never seized. The callbacks run only inside [`UsbFido::read`], on the
//! reading thread's own run loop in a mode of Larsal's own.
//!
//! No test reaches this code (T47): the owner's real-key check is its only
//! proof (carried open under OD-01).

use super::reason;
use crate::{FidoDevice, Reason};
use core::ffi::c_void;
use core::ptr::NonNull;
use objc2_core_foundation::{CFIndex, CFRetained, CFRunLoop, CFString};
use objc2_io_kit::{
    IOHIDDevice, IOHIDReportType, IOReturn, kIOHIDOptionsTypeNone, kIOReturnSuccess,
};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// The most input reports kept between two reads.
const QUEUE_MAX: usize = 64;
/// The run loop mode of the device's callbacks: running it serves nothing
/// else on the thread.
const MODE: &str = "org.larsal.hwkey.fido";
/// The pause when the run loop has nothing to run.
const IDLE: Duration = Duration::from_millis(10);

/// What the callbacks fill; reached only through a raw pointer.
struct Inbox {
    queue: VecDeque<[u8; 64]>,
    dropped: usize,
    removed: bool,
}

/// One opened FIDO interface; closed when dropped.
pub struct UsbFido {
    device: CFRetained<IOHIDDevice>,
    run_loop: CFRetained<CFRunLoop>,
    mode: CFRetained<CFString>,
    /// From `Box::into_raw`; freed in `drop` after the callbacks are gone.
    inbox: NonNull<Inbox>,
    /// The buffer IOKit writes each input report into; from `Box::into_raw`.
    buffer: NonNull<[u8; 64]>,
}

impl UsbFido {
    /// Takes an opened FIDO interface: registers the two callbacks and
    /// schedules the device on this thread's run loop.
    pub(super) fn start(device: CFRetained<IOHIDDevice>) -> Result<UsbFido, Reason> {
        let Some(run_loop) = CFRunLoop::current() else {
            let _ = device.close(kIOHIDOptionsTypeNone);
            return Err(Reason::Failed);
        };
        let inbox = NonNull::from(Box::leak(Box::new(Inbox {
            queue: VecDeque::with_capacity(QUEUE_MAX),
            dropped: 0,
            removed: false,
        })));
        let buffer = NonNull::from(Box::leak(Box::new([0u8; 64])));
        let fido = UsbFido {
            device,
            run_loop,
            mode: CFString::from_static_str(MODE),
            inbox,
            buffer,
        };
        let context = fido.inbox.as_ptr().cast::<c_void>();
        // SAFETY: `buffer` is 64 writable bytes that IOKit fills before each
        // callback, and `context` an `Inbox`; both stay allocated until
        // `drop` has cleared the callbacks and unscheduled the device. Both
        // callbacks have IOKit's signatures and run only inside
        // `run_in_mode` in `read`, on this thread.
        unsafe {
            fido.device.register_input_report_callback(
                fido.buffer.cast::<u8>(),
                64,
                Some(input_report),
                context,
            );
            fido.device
                .register_removal_callback(Some(removed), context);
            fido.device
                .schedule_with_run_loop(&fido.run_loop, &fido.mode);
        }
        Ok(fido)
    }

    fn take(&mut self) -> Result<Option<[u8; 64]>, Reason> {
        // SAFETY: no callback runs outside `run_in_mode`, so nothing else
        // touches the inbox while this reference lives.
        let inbox = unsafe { self.inbox.as_mut() };
        if let Some(report) = inbox.queue.pop_front() {
            return Ok(Some(report));
        }
        if inbox.removed {
            return Err(Reason::Missing);
        }
        Ok(None)
    }

    /// Input reports dropped because the queue was full.
    #[must_use]
    pub fn dropped(&self) -> usize {
        // SAFETY: as in `take`.
        unsafe { self.inbox.as_ref() }.dropped
    }
}

impl FidoDevice for UsbFido {
    fn write(&mut self, report: &[u8; 64]) -> Result<(), Reason> {
        // SAFETY: IOHIDDeviceSetReport reads exactly the 64 bytes it is told
        // from the pointer during this synchronous call and never writes
        // through it (its C type is `const uint8_t *`); `report` is 64 bytes
        // and lives through the call.
        let code = unsafe {
            self.device.set_report(
                IOHIDReportType::Output,
                0,
                NonNull::from(report).cast::<u8>(),
                64,
            )
        };
        if code == kIOReturnSuccess {
            Ok(())
        } else {
            Err(reason(code))
        }
    }

    fn read(&mut self, report: &mut [u8; 64], wait: Duration) -> Result<bool, Reason> {
        let start = Instant::now();
        loop {
            if let Some(got) = self.take()? {
                *report = got;
                return Ok(true);
            }
            let left = wait.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Ok(false);
            }
            let ran = CFRunLoop::run_in_mode(Some(&self.mode), left.as_secs_f64(), true);
            // kCFRunLoopRunFinished: no source in the mode; do not spin.
            if ran.0 == 1 {
                std::thread::sleep(left.min(IDLE));
            }
        }
    }
}

impl Drop for UsbFido {
    fn drop(&mut self) {
        // SAFETY: the run loop and mode the device was scheduled with;
        // registering `None` with a null context (both `_Nullable` in
        // `IOHIDDevice.h`) replaces the stored callbacks, so afterwards IOKit
        // holds no pointer to the inbox or the buffer.
        unsafe {
            self.device
                .unschedule_from_run_loop(&self.run_loop, &self.mode);
            self.device.register_input_report_callback(
                self.buffer.cast::<u8>(),
                64,
                None,
                core::ptr::null_mut(),
            );
            self.device
                .register_removal_callback(None, core::ptr::null_mut());
        }
        // Nothing to do when it fails: the device is gone or already closed.
        let _ = self.device.close(kIOHIDOptionsTypeNone);
        // SAFETY: both came from `Box::leak` in `start`, and no callback can
        // reach them any more (see above).
        unsafe {
            drop(Box::from_raw(self.inbox.as_ptr()));
            drop(Box::from_raw(self.buffer.as_ptr()));
        }
    }
}

/// IOKit's input report callback: copies the report into the queue, or
/// counts it as dropped when the queue is full.
///
/// # Safety
/// `context` is the `Inbox` registered in `start`, alive during the call;
/// `report` points to `length` readable bytes.
unsafe extern "C-unwind" fn input_report(
    context: *mut c_void,
    result: IOReturn,
    _sender: *mut c_void,
    _kind: IOHIDReportType,
    _id: u32,
    report: NonNull<u8>,
    length: CFIndex,
) {
    // SAFETY: as stated above; the callback runs inside `run_in_mode`
    // while `read` holds no reference to the inbox.
    let inbox = unsafe { &mut *context.cast::<Inbox>() };
    let len = usize::try_from(length).unwrap_or(0).min(64);
    // SAFETY: IOKit gives `length` readable bytes at `report`; at most 64
    // are read.
    let bytes = unsafe { core::slice::from_raw_parts(report.as_ptr(), len) };
    if result != kIOReturnSuccess {
        return;
    }
    if inbox.queue.len() >= QUEUE_MAX {
        inbox.dropped = inbox.dropped.saturating_add(1);
        return;
    }
    let mut packet = [0u8; 64];
    packet[..len].copy_from_slice(bytes);
    inbox.queue.push_back(packet);
}

/// IOKit's removal callback: the device is gone; the next read gives
/// `Missing`.
///
/// # Safety
/// As for [`input_report`].
unsafe extern "C-unwind" fn removed(context: *mut c_void, _result: IOReturn, _sender: *mut c_void) {
    // SAFETY: as in `input_report`.
    let inbox = unsafe { &mut *context.cast::<Inbox>() };
    inbox.removed = true;
}

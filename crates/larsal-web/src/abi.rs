//! vault.wasm's hand-written ABI (WEB-01.3, WEB-01.4; B15, B16): the only
//! file of larsal-web with `unsafe`, each block and unsafe attribute with a
//! `// SAFETY:` note. No wasm-bindgen.
//!
//! - Imports, module `larsal`, exactly three: `random(ptr, len) -> i32`,
//!   `now_ms() -> f64`, `zone_offset(ms) -> i32`.
//! - Exports: `memory` (the linker's), `alloc`, `free`, `reply_ptr`,
//!   `reply_len`, `reply_free`, and one `op(ptr, len) -> status` for each
//!   operation of `ops`; the `jsc` build adds `st_*`, the seams of
//!   `selftest`.
//!
//! Buffers are `SecretBytes` kept by address, so every buffer is wiped
//! when it is freed, and a pointer this module did not give out is never
//! freed or read: an operation takes its input buffer out of the map, runs,
//! and drops it (wiped) before it returns, whatever its status. The stack an
//! operation used is wiped when it ends (WEB-01.4; 256 KiB of it), and every
//! block Rust frees is wiped by the module's allocator, `Zeroing` (LD-133).
#![allow(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]

use crate::host;
use crate::ops::{self, Reply, Session, Status};
use larsal_crypto::random::BackendError;
use larsal_crypto::secret::{SecretBytes, scrubbed_deep, wipe_block};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::mem::MaybeUninit;

/// LD-133's zeroing allocator, in vault.wasm (C2-F2): the wrapper larsal-ffi
/// installs on the Mac (larsal-platform's `Zeroing`), with larsal-crypto's
/// volatile wipe in place of `memset_s`, which wasm32 lacks. Every block
/// Rust frees is zeroed before `A` gets it back, so the plain copies a crate
/// frees without a wipe (zxcvbn's copies of a password it rates, F-048) do
/// not stay in linear memory, where the page can read them. `realloc` is the
/// trait's default on purpose: allocate, copy, free through `dealloc`, so
/// the old block of a buffer that grew is zeroed too (the jsc build's
/// `st_grow`).
struct Zeroing<A>(A);

#[global_allocator]
static ALLOC: Zeroing<System> = Zeroing(System);

// SAFETY: every method passes the caller's pointer and layout unchanged to
// `A`, which keeps the GlobalAlloc contract; `dealloc` only writes zeros into
// the block the caller is giving up, before `A` gets it. Nothing here
// allocates, panics or unwinds (`wipe_block` cannot panic).
unsafe impl<A: GlobalAlloc> GlobalAlloc for Zeroing<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc` is passed on unchanged.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as for `alloc`.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller guarantees `ptr` came from this allocator with
        // `layout`, so `layout.size()` bytes at `ptr` (non-null, at most
        // `isize::MAX`) are one block of ours, which nothing else uses until
        // `A::dealloc` takes it back; as `MaybeUninit` bytes they may hold
        // anything, set or not.
        let block = unsafe {
            core::slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), layout.size())
        };
        wipe_block(block);
        // SAFETY: the same pointer and layout go to `A`, which made the block.
        unsafe { self.0.dealloc(ptr, layout) }
    }
}

// SAFETY: the page's import object gives these three functions in the
// module `larsal` with exactly these signatures (WEB-01.3; app.js and the
// jsc harness). `now_ms` and `zone_offset` take and return numbers and touch
// no linear memory, so calling them is safe; `random` writes `len` bytes at
// `ptr`, so each call must pass a writable range of that length (its one
// caller, `draw`, does).
#[link(wasm_import_module = "larsal")]
unsafe extern "C" {
    fn random(ptr: *mut u8, len: usize) -> i32;
    pub(crate) safe fn now_ms() -> f64;
    pub(crate) safe fn zone_offset(ms: f64) -> i32;
}

/// The random crate's custom error code for a failed `random` import.
const RANDOM_FAILED: u16 = 1;

#[derive(Default)]
struct State {
    session: Session,
    /// The buffers `alloc` gave out, by address.
    buffers: BTreeMap<usize, SecretBytes>,
    /// The last operation's reply, until `reply_free` or the next operation.
    reply: Option<SecretBytes>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

/// The random crate's custom backend (B16, version 0.4.3): every byte of
/// `larsal_crypto::random` comes through here from the page's `random`
/// import, at most 65,536 bytes a call. A failed call zeroes `dest` and
/// fails the draw, so the operation that asked fails closed (status 7).
/// rustc exports every `#[no_mangle]` function of a cdylib; the link step of
/// scripts/web-jsc.sh drops this one's export, so vault.wasm's exports stay
/// WEB-01.3's (T03).
// SAFETY: the random crate's src/backends/custom.rs (restored byte for byte)
// declares this one symbol with this signature; nothing else in the build
// defines it.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), BackendError> {
    if len == 0 {
        return Ok(());
    }
    // SAFETY: the random crate passes `len` writable bytes at `dest` (non-null:
    // a slice's pointer), possibly uninitialized; writing zeros initializes
    // them without reading.
    unsafe { core::ptr::write_bytes(dest, 0, len) };
    // SAFETY: those `len` bytes are now initialized and writable, and
    // nothing else uses them until this call returns.
    let dest = unsafe { core::slice::from_raw_parts_mut(dest, len) };
    if host::fill_chunked(dest, draw) {
        Ok(())
    } else {
        Err(BackendError::new_custom(RANDOM_FAILED))
    }
}

/// One `random` import call over all of `chunk`.
fn draw(chunk: &mut [u8]) -> bool {
    // SAFETY: `chunk` is a live, writable slice of `chunk.len()` bytes (at
    // most 65,536: host::fill_chunked); the import writes only inside it.
    unsafe { random(chunk.as_mut_ptr(), chunk.len()) == 0 }
}

/// `alloc(len) -> ptr` (WEB-01.3): `len` zeroed bytes for an input, or 0
/// when they cannot be had (or `len` is 0).
// SAFETY: WEB-01.3's export name, defined once in the build.
#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: usize) -> usize {
    let mut bytes = Vec::new();
    if len == 0 || bytes.try_reserve_exact(len).is_err() {
        return 0;
    }
    bytes.resize(len, 0);
    let buf = SecretBytes::new(bytes);
    let at = buf.expose().as_ptr() as usize;
    STATE.with_borrow_mut(|st| st.buffers.insert(at, buf));
    at
}

/// `free(ptr, len)` (WEB-01.3): fills a buffer `alloc` gave out with zeros
/// and frees it; any other pointer does nothing.
// SAFETY: WEB-01.3's export name, defined once in the build.
#[unsafe(no_mangle)]
pub extern "C" fn free(ptr: usize, _len: usize) {
    STATE.with_borrow_mut(|st| drop(st.buffers.remove(&ptr)));
}

/// `reply_ptr() -> ptr` (WEB-01.3): the last reply's address, 0 for none.
// SAFETY: WEB-01.3's export name, defined once in the build.
#[unsafe(no_mangle)]
pub extern "C" fn reply_ptr() -> usize {
    STATE.with_borrow(|st| {
        st.reply
            .as_ref()
            .map_or(0, |r| r.expose().as_ptr() as usize)
    })
}

/// `reply_len() -> len` (WEB-01.3): the last reply's length, 0 for none.
// SAFETY: WEB-01.3's export name, defined once in the build.
#[unsafe(no_mangle)]
pub extern "C" fn reply_len() -> usize {
    STATE.with_borrow(|st| st.reply.as_ref().map_or(0, SecretBytes::len))
}

/// `reply_free()` (WEB-01.3): fills the reply with zeros and frees it.
// SAFETY: WEB-01.3's export name, defined once in the build.
#[unsafe(no_mangle)]
pub extern "C" fn reply_free() {
    STATE.with_borrow_mut(|st| st.reply = None);
}

/// One operation (WEB-01.4): frees an unread reply, takes the input buffer
/// at `ptr` (or none, for `ptr` and `len` 0), runs `op`, keeps its reply,
/// and wipes the stack `op` used and frees the input, wiped, before it
/// returns. A pointer `alloc` did not give out, or a length that is not its
/// buffer's, is status 1. A status but 0 has no reply, except 4: the key
/// derivation's Argon2 memory in MiB, for the page's message.
fn run(ptr: usize, len: usize, op: fn(&mut Session, &[u8]) -> Reply) -> i32 {
    STATE.with_borrow_mut(|st| {
        st.reply = None;
        let input = if ptr == 0 && len == 0 {
            Some(SecretBytes::new(Vec::new()))
        } else {
            st.buffers.remove(&ptr)
        };
        match input {
            Some(buf) if buf.len() == len => {
                match scrubbed_deep(|| op(&mut st.session, buf.expose())) {
                    Ok(reply) => {
                        st.reply = reply;
                        0
                    }
                    Err(status) => {
                        let mib = st.session.refused_mib.take();
                        st.reply = mib
                            .filter(|_| status == Status::TooCostly)
                            .map(|mib| SecretBytes::new(mib.to_string().into_bytes()));
                        status as i32
                    }
                }
            }
            _ => Status::Unreadable as i32,
        }
    })
}

macro_rules! export_ops {
    ($($name:ident => $op:expr),* $(,)?) => {$(
        #[doc = concat!("`", stringify!($name), "(ptr, len) -> status` (WEB-01.3, WEB-01.4).")]
        // SAFETY: an export name of WEB-01.3's table (or, in the jsc build
        // only, a seam's), each defined once in the build.
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(ptr: usize, len: usize) -> i32 {
            run(ptr, len, $op)
        }
    )*};
}

export_ops! {
    kit_read => ops::signin::kit_read,
    recovery_sign => ops::signin::recovery_sign,
    passkey_key => ops::signin::passkey_key,
    signin_key => ops::signin::signin_key,
    compare_commit => ops::signin::compare_commit,
    compare_code => ops::signin::compare_code,
    seal_open => ops::signin::seal_open,
    account_unlock => ops::signin::account_unlock,
    device_sign => ops::signin::device_sign,
    prf_keep => ops::signin::prf::prf_keep,
    prf_open => ops::signin::prf::prf_open,
    prf_wrap => ops::signin::prf::prf_wrap,
    vault_open => ops::vault_open,
    vault_tree => |s, input| ops::vault_tree(s, input, host::clock()),
    vault_search => |s, input| ops::browse::vault_search(s, input, &host::clock, &host::WebZone),
    entry_detail => |s, input| ops::browse::entry_detail(s, input, host::clock()),
    entry_value => |s, input| ops::browse::entry_value(s, input, host::clock(), &host::WebZone),
    otp_code => |s, input| ops::browse::otp_code(s, input, host::clock()),
    entry_draft => ops::change::entry_draft,
    new_draft => ops::change::new_draft,
    delete_ask => ops::change::delete_ask,
    change_make => |s, input| ops::change::change_make(s, input, host::clock()),
    change_seal => ops::change::change_seal,
    change_done => ops::change::change_done,
    change_drop => ops::change::change_drop,
    vault_update => |s, input| ops::change::vault_update(s, input, host::clock()),
    lock => ops::lock,
}

#[cfg(feature = "selftest")]
use crate::selftest as st;

#[cfg(feature = "selftest")]
export_ops! {
    st_account => st::account,
    st_ceiling => st::ceiling,
    st_crypto_selftest => st::crypto_selftest,
    st_ed25519 => st::ed25519,
    st_gcm => st::gcm,
    st_xwing_public => st::xwing_public,
    st_seal => st::seal,
    st_seal_record => st::seal_record,
    st_open => st::open,
    st_random => st::random,
    st_identity_keypair => st::identity_keypair,
    st_xwing_keypair => st::xwing_keypair,
    st_identity_public => st::identity_public,
    st_sign => st::sign,
    st_kept_xwing_public => st::kept_xwing_public,
    st_kept_seal => st::kept_seal,
    st_kept_open => st::kept_open,
    st_drop_keys => st::drop_keys,
    st_stack_mark => st::stack_mark,
    st_bits => st::bits,
    st_grow => st::grow,
}

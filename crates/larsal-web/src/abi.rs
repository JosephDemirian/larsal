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
//! and drops it (wiped) before it returns, whatever its status.
#![allow(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]

use crate::host;
use crate::ops::{self, Reply, Session, Status};
use larsal_crypto::random::BackendError;
use larsal_crypto::secret::SecretBytes;
use std::cell::RefCell;
use std::collections::BTreeMap;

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
    safe fn zone_offset(ms: f64) -> i32;
}

/// `zone_offset` is WEB-01.3's third import, for larsal-core's `Zone` from
/// E20-S8b (`is:expired` by calendar day, WEB-01.12). Nothing in E20-S3
/// calls it, and the linker drops an import no code names, so this pointer
/// keeps it in vault.wasm's import list (WEB-01 T03). ponytail: goes when
/// E20-S8b's search calls it.
#[used]
static ZONE_OFFSET: extern "C" fn(f64) -> i32 = zone_offset;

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
/// and wipes and frees the input before it returns. A pointer `alloc` did
/// not give out, or a length that is not its buffer's, is status 1.
fn run(ptr: usize, len: usize, op: fn(&mut Session, &[u8]) -> Reply) -> i32 {
    STATE.with_borrow_mut(|st| {
        st.reply = None;
        let input = if ptr == 0 && len == 0 {
            Some(SecretBytes::new(Vec::new()))
        } else {
            st.buffers.remove(&ptr)
        };
        match input {
            Some(buf) if buf.len() == len => match op(&mut st.session, buf.expose()) {
                Ok(reply) => {
                    st.reply = reply;
                    0
                }
                Err(status) => status as i32,
            },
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
    vault_open => ops::vault_open,
    vault_tree => |s, input| ops::vault_tree(s, input, host::clock()),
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
}

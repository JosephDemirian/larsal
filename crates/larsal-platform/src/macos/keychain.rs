//! The delete of one generic password item in the user's default keychain,
//! with macOS's status kept, for `device_key.rs` (E17-S3 round 2, the lead's
//! ruling R1, C2-01). Linked from the Security framework (no crate), as
//! `trust.rs` is: the vendored `SecKeychainItem::delete` drops the status
//! of `SecKeychainItemDelete`.
//!
//! It makes the calls `part_get` and `part_put` make through
//! security-framework, so it reaches the same item in the same keychain:
//! `SecKeychainCopyDefault` (`SecKeychain::default`) and
//! `SecKeychainFindGenericPassword` with that keychain, the service and
//! the account (`find_generic_password`); then `SecKeychainItemDelete` on
//! the item found. The find asks for no password data, so the item's
//! secret is never copied into this process.

use crate::device_key::delete_step;
use std::ffi::{c_char, c_void};
use std::ptr;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(object: *const c_void);
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecKeychainCopyDefault(keychain: *mut *const c_void) -> i32;
    fn SecKeychainFindGenericPassword(
        keychain_or_array: *const c_void,
        service_length: u32,
        service: *const c_char,
        account_length: u32,
        account: *const c_char,
        password_length: *mut u32,
        password_data: *mut *mut c_void,
        item: *mut *const c_void,
    ) -> i32;
    fn SecKeychainItemDelete(item: *const c_void) -> i32;
}

/// `errSecParam` (`SecBase.h`).
const PARAM: i32 = -50;

/// Deletes the generic password item of exactly `service` and `account` in
/// the user's default keychain. macOS's status: 0 when it was deleted,
/// `errSecItemNotFound` (-25300) when there is none, else the code of the
/// call that refused (the default keychain, the search or the delete).
#[must_use]
pub fn generic_password_delete(service: &str, account: &str) -> i32 {
    let (Ok(service_length), Ok(account_length)) =
        (u32::try_from(service.len()), u32::try_from(account.len()))
    else {
        return PARAM;
    };
    let mut keychain = ptr::null();
    // SAFETY: `keychain` is a valid out pointer; on success macOS stores an
    // owned reference there (the Copy rule), released below.
    let status = unsafe { SecKeychainCopyDefault(&raw mut keychain) };
    if let Err(refused) = delete_step(status, keychain.is_null()) {
        return refused;
    }
    let mut item = ptr::null();
    // SAFETY: the two lengths are those of the two `&str`s whose bytes are
    // passed (no terminating zero is read); null password pointers ask for
    // no data; `item` is a valid out pointer that receives an owned
    // reference on success.
    let status = unsafe {
        SecKeychainFindGenericPassword(
            keychain,
            service_length,
            service.as_ptr().cast(),
            account_length,
            account.as_ptr().cast(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut item,
        )
    };
    // SAFETY: `keychain` is the owned reference from `SecKeychainCopyDefault`,
    // released once and not used after.
    unsafe { CFRelease(keychain) };
    if let Err(refused) = delete_step(status, item.is_null()) {
        return refused;
    }
    // SAFETY: `item` is the owned item reference the find gave.
    let status = unsafe { SecKeychainItemDelete(item) };
    // SAFETY: `item` is owned here, released once and not used after.
    unsafe { CFRelease(item) };
    status
}

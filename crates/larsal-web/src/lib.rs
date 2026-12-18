//! larsal-web: the vault code of the web vault, built for
//! `wasm32-unknown-unknown` into `vault.wasm` (E20-S3; WEB-01, B14 to B16).
//!
//! - [`ops`]: the operations of WEB-01.3's table on one [`ops::Session`],
//!   with WEB-01.4's input fields and statuses: the vault's (E20-S3:
//!   `vault_open`, `vault_tree`, `lock`), the sign-in, the add and the
//!   account's unlock (E20-S7: [`ops::signin`]), the kept account key
//!   (E20-S9: [`ops::signin::prf`]), the open vault's search, entries and
//!   codes (E20-S8b: [`ops::browse`]), and one change of an entry and the
//!   server's newer copies (E20-S10: [`ops::change`]).
//! - [`host`]: what the page's imports give, without the foreign calls: the
//!   random draw in chunks of at most 65,536 bytes, the clock from `now_ms`
//!   clamped to the civil range, the zone, and the KDF host of an open.
//! - `abi` (wasm32 only): the hand-written exports and imports, the only
//!   module with `unsafe` (B15).
//! - `selftest` (feature `selftest`, the `jsc` build only): test seams.
//!
//! Search, references, codes, ratings and what an entry shows are
//! larsal-core's, the code the Mac runs (LD-866).
//!
//! Every cipher, hash, key derivation and signature runs in larsal-crypto;
//! random bytes come only from `larsal_crypto::random`, which reaches the
//! page's `random` import through the random crate's custom backend (B16).

// deny, not forbid: abi.rs allows unsafe for the wasm exports and imports
// (B15); every other module forbids it.
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[cfg(target_arch = "wasm32")]
mod abi;
pub mod host;
pub mod ops;
#[cfg(feature = "selftest")]
pub mod selftest;

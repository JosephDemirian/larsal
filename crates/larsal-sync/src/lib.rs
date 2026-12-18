//! Larsal's sync client (E16-S7a; spec SYN-03, SYN-04; spec/research/
//! sync-server.md P3, P4). [`client`] talks to Larsal's own server through
//! larsal-platform `net.rs` with the pinned certificate (SYN-01.2) and signs
//! in with the device key of `device_key.rs` (SYN-04); [`sync`] runs the
//! loop of P3 (download, merge, safe save, upload with `If-Match`, at most
//! 3 tries), its timing (SYN-03.4) and the rollback guard of P4
//! (SYN-03.7); [`state`] is this Mac's local state, never synced
//! (SYN-03.3). The open vault, its merge and its save stay with the caller
//! (larsal-ffi), behind [`sync::Local`]. [`account`] (E17-S1, SYN-06) is the
//! account's keys on this Mac: sign-up with the account password and the
//! Recovery Kit, the pins, the device store, the key-file part through the
//! server and a restore by kit. [`approval`] (E17-S2, SYN-05, SYN-06.11)
//! is a new Mac by approval: the code compare with its commitment first,
//! E's seal of the account secret and N's checks before it pins anything.
//! [`drop`] (E17-S3, SYN-04.9) is this Mac's drop of its account data for
//! a server that revoked it or signed it out everywhere. [`group`]
//! (E18-S2, SHR-02) is the signed member list on this Mac: a new family
//! group, the update with SHR-02.9's checks, the pins, the groups this
//! account takes and the group's status. [`share`] (E18-S3, SHR-01,
//! SHR-03.10 to SHR-03.12) is a shared vault on this Mac: its key and file
//! at the KDF floor, its wraps, its signed uploads, every Mac's check of a
//! version, and the account password's check before its key is taken.
//!
//! Guarantees: nothing runs by itself (no thread, no timer); the session
//! token lives only in memory, in a `SecretString`; no reply text from the
//! server is ever shown or kept (SYN-01.9); every reply is bounded before
//! it is read (SYN-01.10); this crate writes no log line (SYN-01.13, Rust
//! rule 9); only encrypted vault bytes, ids, versions and the device's
//! signature leave the Mac (SYN-03.14); from E17-S1 also the account's
//! public keys, its blob (ciphertext), key-file part wraps and upload
//! signatures (SYN-06, P6, P7); from E18-S3 also a shared vault's versions
//! with SHR-03.10's headers and its vault-key wraps (HPKE ciphertexts).
#![forbid(unsafe_code)]
// Rust rule 4: replies come from the network. Test code is exempt via clippy.toml.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![deny(missing_docs)]

pub mod account;
pub mod approval;
pub mod client;
pub mod drop;
pub mod group;
pub mod share;
pub mod state;
pub mod sync;

#[cfg(feature = "test-server")]
pub mod test_server;

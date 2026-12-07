//! The only door to crypto crates: secret types, random numbers, ciphers, hashes, key derivation, base64,
//! signatures, HPKE, key wrap, the browser bridge channel, the file and folder format primitives,
//! the post-quantum hybrid KEM and composite signature, and the hybrid wrap record and account keys
//! of sync and sharing, and the TLS key exchange group of the link to Larsal's server.
#![forbid(unsafe_code)]
// Rust rule 4: no panics on input. Here, not in Cargo.toml: [lints] workspace = true
// cannot be mixed with a crate lint table. Test code is exempt via clippy.toml.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
// Rust rule 13: every public item says in plain words what it guarantees.
#![deny(missing_docs)]

pub mod account;
pub mod aead;
pub mod base64;
pub mod bech32;
pub mod bridge;
pub mod cipher;
pub mod error;
pub mod gcm;
pub mod hash;
// CRY-04.5's classical suite: E16-S2's known-answer test (T07) and the
// classical record CRY-05 T12 refuses only (CRY-04.15, E25-S3).
#[cfg(test)]
mod hpke;
pub mod kdf;
pub mod keywrap;
pub mod mac;
pub mod pq;
pub mod random;
pub mod secret;
pub mod selftest;
pub mod sign;
pub mod siv;
pub mod ssh;
pub mod stream;
pub mod text;
// E25-S5 (CRY-05.11): the X25519MLKEM768 group for rustls; larsal-platform
// `net` and larsal-server only.
#[cfg(feature = "tls")]
pub mod tls;
pub mod wrap;
pub mod wrap_record;

pub use error::Error;

// E25-S6 (F-959): in this crate's unit tests only, every block handed back
// passes larsal-platform's test probe (a dev-dependency) before the system
// allocator, so a test sees a freed, unwiped copy of a secret by its needle.
#[cfg(test)]
static SEEN: larsal_platform::memory::Seen = larsal_platform::memory::Seen::new();
#[cfg(test)]
#[global_allocator]
static ALLOC: larsal_platform::memory::Probe<std::alloc::System> =
    larsal_platform::memory::Probe(std::alloc::System, &SEEN);

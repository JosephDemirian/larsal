//! Fuzz target `hwkey_cbor` (E24-S3d; INT-06.E24.17, LD-389): larsal-hwkey's CBOR
//! reader on an authenticator's reply, through its fuzz door. Must never panic, hang
//! or allocate from an unchecked length; only definite lengths, nesting below 4 and
//! at most 1,024 bytes are read, and what is read writes back to the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| larsal_hwkey::fuzz_door::cbor(data));

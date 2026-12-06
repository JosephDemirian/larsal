//! Fuzz target `hwkey_ctaphid` (E24-S3d; INT-06.E24.17, LD-389): larsal-hwkey's
//! CTAPHID packets, through its fuzz door. Must never panic, hang or allocate from an
//! unchecked length. Input: a mode byte, then the rest. Even: the rest is one message,
//! cut into packets and put back whole. Odd: the rest is 64-byte input reports read
//! on channel 1 and on the broadcast channel.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| larsal_hwkey::fuzz_door::ctaphid(data));

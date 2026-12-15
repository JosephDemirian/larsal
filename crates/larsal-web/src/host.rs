//! What the page's imports give larsal-web (WEB-01.3), without the foreign
//! calls themselves (those are in `abi`): the random draw in chunks (B16),
//! the clock of `now_ms` (B17, F-1078), the time zone of `zone_offset`
//! (WEB-01.12) and the KDF host of an open (F-1072).
#![forbid(unsafe_code)]

use larsal_crypto::kdf::{Ceilings, Host, SpeedRecord};
use larsal_format::limits::Limits;
use larsal_model::Time;
use std::time::Duration;

/// The most bytes one `random` import call fills: `crypto.getRandomValues`
/// throws above 65,536 (B16, WEB-01.3).
pub const MAX_RANDOM_CALL: usize = 65_536;

/// 9999-12-31T23:59:59.999Z in milliseconds since the Unix epoch: the last
/// instant with a calendar date (larsal-model's civil range).
pub const MAX_CIVIL_MS: f64 = 253_402_300_799_999.0;

/// Fills `dest` through `draw`, at most [`MAX_RANDOM_CALL`] bytes a call, in
/// order. `draw` fills its chunk and says whether it could.
///
/// Guarantees: `true` when every chunk was filled; on the first `false` no
/// further call is made, all of `dest` is zero and the answer is `false`, so
/// no caller can take partial bytes for random ones (WEB-01.3: status 7).
pub fn fill_chunked(dest: &mut [u8], draw: impl FnMut(&mut [u8]) -> bool) -> bool {
    let filled = dest.chunks_mut(MAX_RANDOM_CALL).all(draw);
    if !filled {
        dest.fill(0);
    }
    filled
}

/// A `now_ms` value as time since the Unix epoch, in whole milliseconds
/// (F-1078): NaN and anything before the epoch read as the epoch, anything
/// past year 9999 as [`MAX_CIVIL_MS`], so the vault code never sees a time
/// the model has no calendar date for.
#[must_use]
pub fn clamp_ms(ms: f64) -> Duration {
    let ms = if ms.is_nan() {
        0.0
    } else {
        ms.clamp(0.0, MAX_CIVIL_MS)
    };
    // In 0..=MAX_CIVIL_MS, so the cast keeps the whole milliseconds.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Duration::from_millis(ms as u64)
}

/// The page's clock (`now_ms`, `Date.now()`), clamped: larsal-format's
/// [`larsal_format::Clock`] on the web (B17, WEB-01.9 step 4). The only
/// clock vault.wasm reads (F-1074).
#[must_use]
pub fn clock() -> Duration {
    clamp_ms(now_ms())
}

#[cfg(target_arch = "wasm32")]
fn now_ms() -> f64 {
    crate::abi::now_ms()
}

/// The native build's stand-in for the `now_ms` import: a test clock that
/// [`set_test_now_ms`] sets (0 until then). Never in vault.wasm.
#[cfg(not(target_arch = "wasm32"))]
static TEST_NOW_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(not(target_arch = "wasm32"))]
fn now_ms() -> f64 {
    f64::from_bits(TEST_NOW_MS.load(std::sync::atomic::Ordering::Relaxed))
}

/// Sets the native build's test clock, in milliseconds since the epoch.
#[cfg(not(target_arch = "wasm32"))]
pub fn set_test_now_ms(ms: f64) {
    TEST_NOW_MS.store(ms.to_bits(), std::sync::atomic::Ordering::Relaxed);
}

/// `t` as the `zone_offset` import takes it: milliseconds since the Unix
/// epoch. A vault's times have a 4-digit year, so the value is exact.
#[must_use]
pub fn zone_ms(t: Time) -> f64 {
    const EPOCH: i64 = 62_135_596_800;
    #[allow(clippy::cast_precision_loss)]
    let secs = t.0.saturating_sub(EPOCH) as f64;
    secs * 1_000.0
}

/// The browser's time zone (`zone_offset`, WEB-01.3): local time for
/// `is:expired` (WEB-01.12) and the date placeholders (MOD-08.10).
#[cfg(target_arch = "wasm32")]
pub struct WebZone;

#[cfg(target_arch = "wasm32")]
impl larsal_core::time::Zone for WebZone {
    fn offset(&self, t: Time) -> i64 {
        crate::abi::zone_offset(zone_ms(t)).into()
    }
}

/// The KDF host of a web open (F-1072): the ceiling as the memory, one
/// thread, and fixed sane speed records, so `kdf::assess` never calibrates
/// and never reads a monotonic OS clock (wasm32 has none: `Instant::now`
/// panics there). The time estimate does not matter on the web: the page
/// shows `MSG-WEB-UNLOCKING` instead of asking (WEB-01.10), and
/// [`limits`] puts every ask ceiling out of reach.
#[must_use]
pub fn web_host(ceiling: u64) -> Host {
    Host {
        physical_memory: ceiling,
        logical_processors: 1,
        argon2_record: Some(SpeedRecord {
            count: 1,
            memory_kib: 65_536,
            lanes: 1,
            ms: 1_000,
        }),
        aes_record: Some(SpeedRecord {
            count: 1_000_000,
            memory_kib: 0,
            lanes: 1,
            ms: 1_000,
        }),
    }
}

/// larsal-format's limits on the web: the Mac's, with no ask band (the web
/// cannot ask; WEB-01.10's memory ceiling replaces it, checked first by
/// `ops::vault_open`) and the iteration refusal kept.
#[must_use]
pub fn limits() -> Limits {
    Limits {
        kdf: Ceilings {
            refuse_iterations: Limits::DEFAULT.kdf.refuse_iterations,
            ask_memory_kib: u64::MAX,
            ask_lanes: u64::MAX,
            ask_ms: u64::MAX,
        },
        ..Limits::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e20_s3_b16_random_draws_in_chunks_of_at_most_65536() {
        for len in [0usize, 1, 65_535, 65_536, 65_537, 200_000] {
            let mut calls = Vec::new();
            let mut buf = vec![0u8; len];
            assert!(fill_chunked(&mut buf, |c| {
                calls.push(c.len());
                c.fill(0xa5);
                true
            }));
            // B16's figure itself, not the constant: a constant over it fails.
            assert!(calls.iter().all(|n| (1..=65_536).contains(n)), "{calls:?}");
            assert_eq!(calls.iter().sum::<usize>(), len);
            assert!(buf.iter().all(|b| *b == 0xa5));
        }
    }

    #[test]
    fn e20_s3_b16_a_failed_draw_zeroes_everything_and_stops() {
        let mut buf = vec![7u8; 200_000];
        let mut calls = 0;
        let ok = fill_chunked(&mut buf, |c| {
            calls += 1;
            c.fill(0xa5);
            calls < 2
        });
        assert!(!ok);
        assert_eq!(calls, 2);
        assert!(buf.iter().all(|b| *b == 0));
    }

    #[test]
    fn f1078_now_ms_is_clamped_to_the_civil_range() {
        assert_eq!(clamp_ms(f64::NAN), Duration::ZERO);
        assert_eq!(clamp_ms(-1.0), Duration::ZERO);
        assert_eq!(clamp_ms(f64::NEG_INFINITY), Duration::ZERO);
        assert_eq!(
            clamp_ms(1_765_000_000_123.9),
            Duration::from_millis(1_765_000_000_123)
        );
        let last = Duration::from_millis(253_402_300_799_999);
        assert_eq!(clamp_ms(MAX_CIVIL_MS), last);
        assert_eq!(clamp_ms(MAX_CIVIL_MS + 1.0), last);
        assert_eq!(clamp_ms(f64::INFINITY), last);
        assert_eq!(clamp_ms(f64::MAX), last);
        // The last instant is still a calendar date for the model.
        let secs = i64::try_from(last.as_secs()).unwrap();
        let t = larsal_model::Time::from_unix(secs).unwrap();
        assert!(t.to_civil().is_some());
        assert!(
            larsal_model::Time::from_unix(secs + 1)
                .unwrap()
                .to_civil()
                .is_none()
        );
    }

    #[test]
    fn e20_s8b_web01_3_the_zone_is_asked_in_milliseconds_since_1970() {
        let at = |secs: i64| zone_ms(Time::from_unix(secs).unwrap());
        assert_eq!(at(0), 0.0);
        assert_eq!(at(1_793_000_000), 1_793_000_000_000.0);
        assert_eq!(at(-86_400), -86_400_000.0);
        assert_eq!(at(253_402_300_799), 253_402_300_799_000.0);
        // Any i64 a file could hold stays a number.
        assert!(zone_ms(Time(i64::MIN)).is_finite() && zone_ms(Time(i64::MAX)).is_finite());
    }

    #[test]
    fn f1072_the_web_host_never_calibrates() {
        use larsal_crypto::kdf::{Argon2Type, KdfParams, Verdict, assess};
        for memory_kib in [65_536u64, 262_144, 1_048_576] {
            let params = KdfParams::Argon2 {
                kind: Argon2Type::Id,
                version: 0x13,
                iterations: 2,
                memory_kib,
                lanes: 8,
                salt: vec![0; 32],
            };
            let mut host = web_host(4 << 30);
            let before = host.clone();
            let verdict = assess(&params, &mut host, &limits().kdf, None).unwrap();
            assert!(matches!(verdict, Verdict::Run(_)));
            // A calibration would have replaced a record.
            assert_eq!(host, before);
        }
        let aes = KdfParams::AesKdf {
            rounds: 60_000_000,
            seed: vec![0; 32],
        };
        let mut host = web_host(256 << 20);
        let before = host.clone();
        assert!(matches!(
            assess(&aes, &mut host, &limits().kdf, None).unwrap(),
            Verdict::Run(_)
        ));
        assert_eq!(host, before);
    }
}
